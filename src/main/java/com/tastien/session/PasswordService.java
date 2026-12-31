package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.CryptoService.*;
import static com.tastien.session.Protocol.*;
import static com.tastien.web.ApiError.*;

import com.tastien.session.AuthorizationService.Attempt;
import com.tastien.session.SessionService.Login;
import com.tastien.web.*;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.stereotype.Service;

@Service
record PasswordService(
        DSLContext db,
        AuthorizationService authorizations,
        CryptoService crypto,
        SessionService sessions,
        Audit audit,
        SmsService sms) {
    static final org.springframework.security.crypto.argon2.Argon2PasswordEncoder HASH =
            new org.springframework.security.crypto.argon2.Argon2PasswordEncoder(
                    16, 32, 1, 65536, 3);
    private static final String DUMMY = HASH.encode(secret());
    private static final java.util.concurrent.Semaphore slots =
            new java.util.concurrent.Semaphore(4);

    private static <T> T bounded(java.util.function.Supplier<T> fn) {
        require(slots.tryAcquire(), RATE_LIMITED);
        try {
            return fn.get();
        } finally {
            slots.release();
        }
    }

    Login login(String intent, String password, LoginRequest body) {
        boolean verify = body == null;
        require(
                password != null && password.codePointCount(0, password.length()) <= 128,
                INVALID_CREDENTIALS);

        String username;
        if (verify) {

            username =
                    db.fetchSingle(
                                    "select username from iam.account where id=?",
                                    sessions.current().accountId())
                            .get(0, String.class);
        } else {

            sms.captcha(body.captcha());
            require(body.username() != null && body.username().length() <= 64, INVALID_CREDENTIALS);
            username = body.username().strip().toLowerCase(Locale.ROOT);
        }
        authorizations.limit("password", username + "@" + authorizations.ip(), 900, 5);
        authorizations.limit("passwordSource", authorizations.ip(), 60, 30);
        authorizations.limit("passwordUser", username, 900, 30);
        boolean recovery = intent.equals("recover");
        var row =
                db.fetchOne(
                        """
                        select a.id,c.type,c.hash
                        from iam.account a join iam.credential c on c.account_id=a.id
                        where lower(a.username)=lower(?) and a.enabled and not a.mfa_required
                        and c.revoked_at is null and (c.expires_at is null or c.expires_at>now())
                        and ((? and a.status='recovering' and c.type='recovery')
                        or (not ? and ((a.status='active' and c.type='password') or (a.status='pending' and c.type='temporary')))) for update of a,c
                        """,
                        username,
                        recovery,
                        recovery);
        UUID account = row == null ? null : row.get("id", UUID.class);
        String hash = row == null ? DUMMY : row.get("hash", String.class);
        if (!bounded(() -> HASH.matches(password, hash)) || account == null) {

            audit.write(account, "login", "failed");
            throw new ApiFailure(INVALID_CREDENTIALS);
        }
        String name = username.toLowerCase(Locale.ROOT);
        db.execute(
                "delete from iam.rate_limit where policy='password' and subject_hash=?",
                crypto.digest("password", name + "@" + authorizations.ip()));
        if (verify) {
            check(
                    account.equals(sessions.current().accountId())
                            && "password".equals(row.get("type")));
            var f = authorizations.begin(intent);
            String next = intent.equals("phone") ? "phone" : "password";
            var grant = authorizations.grant(f, account, next, next);
            return new Login(next, null, null, 300, null, grant.grant(), null, f.id(), null);
        }
        if ("password".equals(row.get("type"))) {

            return sessions.login(account, authorizations.client(), "password");
        }
        String scene = recovery ? "recover" : "activate";
        var f = authorizations.begin(scene);
        var grant = authorizations.grant(f, account, "sms", "authorize");
        return new Login(
                scene, null, null, 300, null, grant.grant(), sms.mask(account), f.id(), null);
    }

    Next save(SetPasswordRequest m) {
        boolean adminIssue =
                db.fetchSingle(
                                "select exists(select from iam.auth_attempt where id=? and scene='issue')",
                                m.authorizationId())
                        .get(0, boolean.class);
        if (adminIssue) sessions.resources().lockRevision(true);
        Attempt f = authorizations.lock(m.authorizationId());
        f.expect(
                "activate.password",
                "reset.password",
                "change.password",
                "recover.password",
                "issue.temporary",
                "issue.recovery");
        if (f.scene().equals("issue"))
            sessions.admin(f.step().equals("temporary") ? "password" : "recover");
        String type = f.step();
        boolean issue = f.scene().equals("issue");
        String value = m.password();
        require(
                value != null
                        && !value.isBlank()
                        && value.codePointCount(0, value.length()) >= (issue ? 20 : 15)
                        && value.codePointCount(0, value.length()) <= 128
                        && value.codePoints().distinct().limit(2).count() > 1
                        && !value.strip()
                                .matches(
                                        "(?i)(?:1234567890?|qwerty|password|admin|12345)+[!@0-9]*"),
                VALIDATION_FAILED);
        authorizations.authorize(f, m.grant(), type);
        String hash = bounded(() -> HASH.encode(value));
        if (f.scene().equals("recover")) {
            check(
                    db.fetchOne(
                                    "select id from iam.recovery where account_id=? and status='pending' and expires_at>now()",
                                    f.account())
                            != null);
            sms.replace(f);
            db.execute(
                    "update iam.recovery set status='done' where account_id=? and status='pending'",
                    f.account());
        }
        if (f.scene().equals("activate"))
            check(
                    db.execute(
                                    "update iam.phone set status='verified',verified_at=now() where account_id=? and status='reserved'",
                                    f.account())
                            == 1);
        db.execute(
                "update iam.credential set revoked_at=now() where account_id=? and revoked_at is null",
                f.account());
        db.execute(
                """
                insert into iam.credential(account_id,type,hash,expires_at,created_by)
                values(?,?,?,case when ? then now()+interval '24 hours' end,?)
                """,
                f.account(),
                type,
                hash,
                issue,
                issue ? sessions.current().accountId() : f.account());
        if (!issue)
            db.execute(
                    "update iam.account set status='active',activated_at=coalesce(activated_at,now()) where id=?",
                    f.account());
        sessions.revokeAll(f.account(), f.scene());
        authorizations.complete(f);
        if (f.scene().equals("change")) sessions.clearBrowser();
        return new Next(issue ? "done" : "login");
    }
}
