package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;

import com.tastien.web.ApiFailure;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

@Service
record SigningRegistration(ObjectMapper json, StringRedisTemplate redis) {
    private static final String KEY = "requestSigningKey";
    private static final String ID = "requestSigningRegistration";

    void web(HttpServletRequest request, Protocol.BootstrapRequest body) {
        require(!SessionService.app(request), ACCESS_DENIED);
        var key = encode(body);
        var session = request.getSession();
        var previous = session.getAttribute(KEY);
        if (previous != null && !key.equals(previous)) {
            require(session.getAttribute("iam") == null, ACCESS_DENIED);
            session.invalidate();
            session = request.getSession();
            previous = null;
        }
        if (previous == null) {
            require(session.getAttribute("iam") == null, ACCESS_DENIED);
            session.setAttribute(KEY, key);
            session.setAttribute(ID, UUID.randomUUID().toString());
            session.setMaxInactiveInterval(300);
        }
    }

    String app(HttpServletRequest request, Protocol.BootstrapRequest body) {
        require(SessionService.app(request), ACCESS_DENIED);
        String id = UUID.randomUUID().toString();
        redis.opsForValue().set("auth:registration:" + id, encode(body), Duration.ofMinutes(5));
        return id;
    }

    String resolve(HttpServletRequest request) {
        if (SessionService.app(request)) {
            if (request.getHeader("Authorization") != null) throw new ApiFailure(ACCESS_DENIED);
            var key = redis.opsForValue().get("auth:registration:" + id(request));
            require(key != null, SESSION_EXPIRED);
            return key;
        }
        var session = request.getSession(false);
        require(session != null && session.getAttribute(KEY) instanceof String, SESSION_EXPIRED);
        return (String) session.getAttribute(KEY);
    }

    static String id(HttpServletRequest request) {
        if (SessionService.app(request)) {
            var id = RequestProof.header(request, "X-App-Registration");
            require(id.matches("[0-9a-f-]{36}"), SESSION_EXPIRED);
            return id;
        }
        var session = request.getSession(false);
        require(session != null && session.getAttribute(ID) instanceof String, SESSION_EXPIRED);
        return (String) session.getAttribute(ID);
    }

    private String encode(Protocol.BootstrapRequest body) {
        try {
            var key = new RequestProof.Key("EC", body.crv(), body.x(), body.y());
            key.publicKey().toECPublicKey();
            return json.writeValueAsString(key);
        } catch (Exception error) {
            throw new ApiFailure(BAD_SIGNATURE);
        }
    }
}
