package com.tastien.session;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.jooq.DSLContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * HTTPS gateway accepts form-urlencoded E.164 phone, template and code. Never log payload or
 * response.
 */
@Service
class SmsDelivery {
    final DSLContext db;
    final CryptoService crypto;
    final String url, token;
    final io.micrometer.core.instrument.MeterRegistry meters;
    final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    SmsDelivery(
            DSLContext db,
            CryptoService crypto,
            @Value("${iam.sms.url:}") String url,
            @Value("${iam.sms.token:}") String token,
            org.springframework.core.env.Environment env,
            io.micrometer.core.instrument.MeterRegistry meters) {
        this.meters = meters;
        this.db = db;
        this.crypto = crypto;
        this.url = url;
        this.token = token;
        if (!env.matchesProfiles("test", "local") || !url.isBlank()) {
            if (!url.startsWith("https://") || token.isBlank())
                throw new IllegalStateException("Configure IAM_SMS_URL and IAM_SMS_TOKEN");
        }
    }

    @Scheduled(fixedDelay = 1000)
    @Transactional
    void dispatch() {
        if (url.isBlank()) return;
        var row =
                db.fetchOne(
                        """
                        select s.* from notify.sms s join iam.challenge c on c.id=s.challenge_id
                        join iam.auth_attempt f on f.id=c.authorization_id
                        where s.status='queued' and s.retry_at<=now() and c.used_at is null and c.revoked_at is null
                        and c.expires_at>now() and f.expires_at>now() and f.used_at is null
                        order by s.retry_at limit 1 for update of s skip locked
                        """);
        if (row == null) return;
        var parts =
                new String(
                                crypto.open(
                                        "sms" + row.get("challenge_id"),
                                        row.get("payload", byte[].class)),
                                StandardCharsets.UTF_8)
                        .split(" ");
        var body =
                "phone=%2B"
                        + parts[0].substring(1)
                        + "&code="
                        + parts[1]
                        + "&template="
                        + row.get("template");
        var req =
                HttpRequest.newBuilder(URI.create(url))
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", row.get("id").toString())
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .timeout(Duration.ofSeconds(3))
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build();
        boolean ok = false;
        try {
            ok = client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode() / 100 == 2;
        } catch (java.io.IOException ignored) {
            /* retry with the same idempotency key */
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        String status = ok ? "sent" : row.get("attempts", Integer.class) >= 2 ? "failed" : "queued";
        meters.counter("iam.sms.delivery", "status", status).increment();
        db.execute(
                "update notify.sms set status=?,attempts=attempts+1,retry_at=now()+interval '5 seconds',payload=case when ?='queued' then payload end where id=?",
                status,
                status,
                row.get("id"));
    }
}
