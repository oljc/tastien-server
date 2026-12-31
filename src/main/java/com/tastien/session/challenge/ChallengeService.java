package com.tastien.session.challenge;

import java.util.Locale;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ChallengeService {

    private final JdbcClient jdbc;

    public ChallengeService(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public String replace(String sessionId) {
        var code = SecureCaptchaCodeGenerator.generate();
        var image = CaptchaImage.render(code);
        jdbc.sql(
                        """
                        INSERT INTO challenge.login_captcha(session_id,verifier,expires_at)
                        VALUES (:id,:verifier,now()+interval '2 minutes')
                        ON CONFLICT (session_id) DO UPDATE
                        SET verifier=excluded.verifier,expires_at=excluded.expires_at
                        """)
                .param("id", sessionId)
                .param("verifier", Fingerprint.of(sessionId, code))
                .update();
        return image;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean consumeCurrent(String sessionId, String code) {
        return jdbc.sql(
                        """
                        DELETE FROM challenge.login_captcha WHERE session_id=:id
                        RETURNING expires_at > clock_timestamp() AND verifier=:verifier
                        """)
                .param("id", sessionId)
                .param("verifier", Fingerprint.of(sessionId, code.strip().toUpperCase(Locale.ROOT)))
                .query(Boolean.class)
                .optional()
                .orElse(false);
    }

    @Scheduled(fixedDelay = 60000)
    void cleanup() {
        jdbc.sql("DELETE FROM challenge.login_captcha WHERE expires_at <= now()").update();
    }
}
