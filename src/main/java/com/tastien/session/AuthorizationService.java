package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.CryptoService.*;
import static com.tastien.session.Protocol.*;
import static com.tastien.web.ApiError.*;

import com.tastien.web.*;
import jakarta.servlet.http.*;
import java.util.*;
import org.jooq.DSLContext;
import org.jooq.Record;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
record AuthorizationService(
        DSLContext db,
        CryptoService crypto,
        SessionService sessions,
        Audit audit,
        tools.jackson.databind.ObjectMapper json,
        HttpServletRequest req) {
    record Attempt(
            UUID id,
            UUID account,
            String scene,
            String step,
            String client,
            Long version,
            byte[] phone) {
        void expect(String... accepted) {
            check(List.of(accepted).contains(scene + "." + step));
        }
    }

    String ip() {
        return req.getRemoteAddr();
    }

    void limit(String key, String subject, int seconds, int max) {
        int changed =
                db.execute(
                        """
                        insert into iam.rate_limit as r(policy,subject_hash,expires_at) values(?,?,now()+?*interval '1 second')
                        on conflict(policy,subject_hash) do update set
                          count=case when r.expires_at<=now() then 1 else r.count+1 end,
                          window_start=case when r.expires_at<=now() then now() else r.window_start end,
                          expires_at=case when r.expires_at<=now() then excluded.expires_at else r.expires_at end
                        where r.expires_at<=now() or r.count<?
                        """,
                        key,
                        crypto.digest(key, subject),
                        seconds,
                        max);
        if (changed == 0) {
            audit.write(null, key, "limited");
            throw new ApiFailure(RATE_LIMITED);
        }
    }

    String registrationId() {
        return SigningRegistration.id(req);
    }

    String fingerprint() {
        return RequestProof.current(req).fingerprint();
    }

    private byte[] binding() {
        return crypto.digest("proof", fingerprint());
    }

    String client() {
        if (!SessionService.app(req)) return "web";
        return "ios".equals(req.getHeader("X-App-Platform")) ? "ios" : "android";
    }

    Attempt begin(String scene) {
        limit("authorization", ip(), 60, 60);
        UUID operator =
                Set.of("change", "phone", "issue").contains(scene) ? sessions.current().id() : null;
        UUID id =
                db.fetchSingle(
                                "insert into iam.auth_attempt(scene,client,binding_hash,operator_session) values(?,?,?,?) returning id",
                                scene,
                                client(),
                                binding(),
                                operator)
                        .get(0, UUID.class);
        return lock(id);
    }

    Attempt lock(UUID id) {
        check(id != null);
        Record row =
                db.fetchOne(
                        "select * from iam.auth_attempt where id=? and used_at is null and expires_at>clock_timestamp() and binding_hash=? for update",
                        id,
                        binding());
        check(row != null);
        if (row.get("operator_session") != null) {
            if (req.getAttribute("iam") == null) {
                check(sessions.signingKey(req).equals(RequestProof.current(req).jwk()));
                req.setAttribute("iam", sessions.resolve(req));
            }
            check(sessions.current().id().equals(row.get("operator_session")));
        }
        var account = row.get("account_id", UUID.class);
        Long version = row.get("auth_version", Long.class);
        if (account != null)
            check(
                    db.fetchOne(
                                    "select id from iam.account where id=? and auth_version=? and enabled and not mfa_required and status in ('active','pending','recovering') for update",
                                    account,
                                    version)
                            != null);
        return new Attempt(
                id,
                account,
                row.get("scene", String.class),
                row.get("step", String.class),
                row.get("client", String.class),
                version,
                row.get("phone", byte[].class));
    }

    String decrypt(String ciphertext, String purpose) {
        require(ciphertext != null, UNREADABLE_REQUEST);
        return crypto.decrypt(ciphertext, purpose, RequestProof.current(req));
    }

    void step(Attempt f, String step) {
        db.execute("update iam.auth_attempt set step=? where id=?", step, f.id);
    }

    void complete(Attempt f) {
        db.execute(
                "update iam.auth_attempt set step='done',used_at=now(),phone=null where id=?",
                f.id);
    }

    Grant grant(Attempt f, UUID account, String purpose, String step) {
        String token = secret();
        db.execute(
                "update iam.auth_attempt set step=?,account_id=?,auth_version=(select auth_version from iam.account where id=?) where id=?",
                step,
                account,
                account,
                f.id);
        db.execute(
                """
                insert into iam.auth_grant(authorization_id,account_id,purpose,digest,auth_version,expires_at)
                select id,account_id,?,?,auth_version,least(expires_at,now()+interval '5 minutes') from iam.auth_attempt where id=?
                """,
                purpose,
                crypto.digest("grant", token),
                f.id);
        return new Grant(token, step, 300, f.id);
    }

    void authorize(Attempt f, String token, String purpose) {
        check(
                token != null
                        && db.execute(
                                        """
                                        update iam.auth_grant set used_at=now() where authorization_id=? and account_id=? and auth_version=? and purpose=?
                                        and digest=? and expires_at>clock_timestamp() and used_at is null and revoked_at is null
                                        """,
                                        f.id,
                                        f.account,
                                        f.version,
                                        purpose,
                                        crypto.digest("grant", token))
                                == 1);
    }

    @Scheduled(fixedDelay = 60000)
    void cleanup() {
        db.execute("delete from iam.auth_attempt where expires_at<=now() or used_at is not null");
        db.execute("delete from iam.rate_limit where expires_at<=now()");
        db.execute("delete from iam.audit where created_at<now()-interval '180 days'");
        db.execute(
                "delete from iam.session where expires_at<=now() or idle_until<=now() or revoked_at is not null");
        db.execute("delete from iam.token where type='access' and expires_at<=now()");
        db.execute(
                "update notify.sms set payload=null,status='expired' where payload is not null and (challenge_id is null or created_at<=now()-interval '5 minutes')");
    }
}
