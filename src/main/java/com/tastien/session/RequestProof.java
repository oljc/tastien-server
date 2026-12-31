package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.CryptoService.*;
import static com.tastien.web.ApiError.*;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.util.Base64URL;
import com.tastien.web.*;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.*;
import java.net.URI;
import java.security.*;
import java.time.*;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

@Component
record RequestProof(
        ObjectMapper json, StringRedisTemplate redis, @Value("${iam.origin}") String origin) {
    record Key(String kty, String crv, String x, String y) {
        ECKey publicKey() {
            require(
                    "EC".equals(kty)
                            && "P-256".equals(crv)
                            && x != null
                            && y != null
                            && x.matches("[A-Za-z0-9_-]{43}")
                            && y.matches("[A-Za-z0-9_-]{43}")
                            && encode(decode(x)).equals(x)
                            && encode(decode(y)).equals(y),
                    BAD_SIGNATURE);
            return new ECKey.Builder(Curve.P_256, new Base64URL(x), new Base64URL(y)).build();
        }
    }

    record Proof(String jwk, String fingerprint, long timestamp, String nonce) {}

    static Proof current(HttpServletRequest r) {
        return (Proof) r.getAttribute(Proof.class.getName());
    }

    static final Set<String> PUBLIC =
            Set.of(
                    "login",
                    "captcha",
                    "sms/send",
                    "activate/verify",
                    "reset/verify",
                    "recover/verify",
                    "password/set",
                    "refresh");

    static boolean bootstrap(HttpServletRequest r) {
        return "POST".equals(r.getMethod())
                && Set.of("/api/v1/auth/bootstrap", "/api/v1/auth/app/bootstrap")
                        .contains(r.getRequestURI());
    }

    static boolean anonymous(HttpServletRequest r) {
        String path = r.getRequestURI();
        return r.getMethod().equals("POST")
                && path.startsWith("/api/v1/auth/")
                && PUBLIC.contains(path.substring("/api/v1/auth/".length()));
    }

    static String header(HttpServletRequest r, String name) {
        var values = Collections.list(r.getHeaders(name));
        if (values.isEmpty()) return "";
        require(
                values.size() == 1
                        && !values.getFirst().isBlank()
                        && !values.getFirst().contains(","),
                BAD_SIGNATURE);
        return values.getFirst();
    }

    HttpServletRequest verify(HttpServletRequest r, String stored) throws IOException {
        String method = r.getMethod(), path = r.getRequestURI();
        String expectedOrigin = origin.replace("{port}", Integer.toString(r.getLocalPort()));
        String host = URI.create(expectedOrigin).getRawAuthority();
        require(host != null && host.equalsIgnoreCase(header(r, "Host")), ACCESS_DENIED);
        String time = header(r, "X-Timestamp"),
                nonce = header(r, "X-Nonce"),
                sig = header(r, "X-Signature");
        require(
                time.matches("[1-9][0-9]{0,11}")
                        && nonce.matches(
                                "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
                        && sig.matches("[a-zA-Z0-9_-]{86}"),
                BAD_SIGNATURE);
        long timestamp = Long.parseLong(time), now = Instant.now().getEpochSecond();
        require(timestamp > now - 60 && timestamp <= now + 30, BAD_TIME);
        String type = header(r, "Content-Type");
        require(
                header(r, "Content-Encoding").isEmpty()
                        && (type.isEmpty() || type.equals("application/json")),
                UNSUPPORTED_MEDIA_TYPE);
        byte[] body = r.getInputStream().readNBytes(1048577);
        require(
                body.length <= 1048576
                        && (body.length == 0 || !type.isEmpty() && !method.equals("GET")),
                UNREADABLE_REQUEST);
        require(!path.equals("/api/v1/auth/captcha") || body.length == 0, UNREADABLE_REQUEST);
        Proof proof;
        try {
            var key = json.readValue(stored, Key.class);
            var ec = key.publicKey();
            var digest =
                    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
            String base =
                    String.join(
                            "\n",
                            "TASTIEN-SIGN-V1",
                            method,
                            host,
                            path,
                            Objects.toString(r.getQueryString(), ""),
                            type,
                            digest,
                            time,
                            nonce,
                            header(r, "X-Context-Version"),
                            header(r, "Idempotency-Key"));
            var verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(ec.toECPublicKey());
            verifier.update(bytes(base));
            byte[] raw = decode(sig);
            require(encode(raw).equals(sig) && verifier.verify(raw), BAD_SIGNATURE);
            proof =
                    new Proof(
                            json.writeValueAsString(key),
                            ec.computeThumbprint().toString(),
                            timestamp,
                            nonce);
        } catch (Exception e) {
            throw new ApiFailure(BAD_SIGNATURE);
        }
        require(timestamp > Instant.now().getEpochSecond() - 60, BAD_TIME);
        var key = "sig:v1:" + proof.fingerprint() + ":" + nonce;
        try {
            require(
                    Boolean.TRUE.equals(
                            redis.opsForValue()
                                    .setIfAbsent(
                                            key, "1", Duration.ofSeconds(timestamp + 90 - now))),
                    REPLAY);
        } catch (org.springframework.dao.DataAccessException e) {
            throw new ApiFailure(REPLAY_UNAVAILABLE);
        }
        require(timestamp > Instant.now().getEpochSecond() - 60, BAD_TIME);
        r.setAttribute(Proof.class.getName(), proof);
        return new HttpServletRequestWrapper(r) {
            @Override
            public ServletInputStream getInputStream() {
                var in = new ByteArrayInputStream(body);
                return new ServletInputStream() {
                    public int read() {
                        return in.read();
                    }

                    public int read(byte[] b, int off, int len) {
                        return in.read(b, off, len);
                    }

                    public boolean isFinished() {
                        return in.available() == 0;
                    }

                    public boolean isReady() {
                        return true;
                    }

                    public void setReadListener(ReadListener listener) {
                        throw new UnsupportedOperationException();
                    }
                };
            }

            @Override
            public BufferedReader getReader() {
                return new BufferedReader(
                        new InputStreamReader(
                                getInputStream(), java.nio.charset.StandardCharsets.UTF_8));
            }
        };
    }
}
