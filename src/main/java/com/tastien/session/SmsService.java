package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.CryptoService.*;
import static com.tastien.session.Protocol.*;
import static com.tastien.web.ApiError.*;

import com.tastien.session.AuthorizationService.Attempt;
import com.tastien.session.challenge.ChallengeService;
import com.tastien.web.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.stereotype.Service;

@Service
record SmsService(
        DSLContext db,
        AuthorizationService authorizations,
        CryptoService crypto,
        Audit audit,
        ChallengeService images) {
    String mask(UUID account) {
        return db.fetchOptional(
                        "select tail from iam.phone where account_id=? and status<>'released'",
                        account)
                .map(r -> "*******" + r.get(0))
                .orElse(null);
    }

    Challenge image() {
        authorizations.limit("captcha", authorizations.ip(), 60, 30);
        return new Challenge(images.replace(authorizations.registrationId()), 120);
    }

    void captcha(String code) {
        if (!images.consumeCurrent(authorizations.registrationId(), Objects.toString(code, ""))) {
            audit.write(null, "captcha", "failed");
            throw new ApiFailure(INVALID_CAPTCHA);
        }
    }

    void bind(UUID account, String number, String status) {
        db.execute(
                """
                insert into iam.phone(account_id,cipher,digest,tail,key_id,status,verified_at)
                values(?,?,?,?,'data1',?,case when ?='verified' then now() end)
                """,
                account,
                crypto.seal("phone" + account, bytes(number)),
                crypto.digest("phone", number),
                number.substring(number.length() - 4),
                status,
                status);
    }

    String bound(UUID id) {
        var row =
                db.fetchOne(
                        "select cipher from iam.phone where account_id=? and status<>'released'",
                        id);
        check(row != null);
        return new String(
                crypto.open("phone" + id, row.get(0, byte[].class)), StandardCharsets.UTF_8);
    }

    void replace(Attempt f) {
        var number = new String(crypto.open("new" + f.id(), f.phone()), StandardCharsets.UTF_8);
        db.execute(
                "update iam.phone set status='released',released_at=now() where account_id=? and status<>'released'",
                f.account());
        bind(f.account(), number, "verified");
    }

    Sent send(SmsSendRequest m) {
        if (m.authorizationId() == null)
            check("reset".equals(m.scene()) || "login".equals(m.scene()));
        var f =
                m.authorizationId() == null
                        ? authorizations.begin(m.scene())
                        : authorizations.lock(m.authorizationId());
        f.expect(
                "login.start",
                "reset.start",
                "activate.authorize",
                "recover.authorize",
                "phone.old",
                "phone.new",
                "login.sms",
                "reset.sms",
                "activate.sms",
                "recover.sms",
                "phone.oldCode",
                "phone.newCode");
        String scene = f.scene();
        boolean old = scene.equals("phone") && f.step().startsWith("old");
        boolean publicSms = scene.equals("login") || scene.equals("reset");
        boolean reserved = scene.equals("activate") || old;
        String number = reserved ? bound(f.account()) : phone(m.phone());
        var target = crypto.digest("phone", number);
        if (publicSms && f.step().equals("start")) {
            boolean risky =
                    db.fetchOne(
                                    "select 1 from iam.rate_limit where policy='smsHour' and subject_hash=? and count>=2 and expires_at>now()",
                                    crypto.digest("smsHour", number))
                            != null;
            if (scene.equals("reset") || risky || m.captcha() != null) captcha(m.captcha());
        }
        if (publicSms && f.step().equals("sms"))
            check(java.security.MessageDigest.isEqual(f.phone(), target));
        authorizations.limit("smsIp", authorizations.ip(), 3600, 30);
        authorizations.limit("smsMinute", number, 60, 1);
        authorizations.limit("smsHour", number, 3600, 5);
        authorizations.limit("smsDay", number, 86400, 10);
        if (f.step().equals("authorize")) authorizations.authorize(f, m.grant(), "sms");
        String purpose = scene.equals("phone") ? (old ? "oldCode" : "newCode") : scene;
        String step = scene.equals("phone") ? purpose : "sms";
        boolean deliver = true;
        if (publicSms) {
            var row =
                    db.fetchOne(
                            """
                            select a.id,a.auth_version from iam.account a join iam.phone p on p.account_id=a.id
                            where p.digest=? and p.status='verified' and a.enabled and not a.mfa_required and a.status='active'
                            """,
                            target);
            deliver = row != null;
            db.execute(
                    "update iam.auth_attempt set account_id=?,auth_version=?,phone=? where id=?",
                    deliver ? row.get(0) : null,
                    deliver ? row.get(1) : null,
                    target,
                    f.id());
        } else if (!reserved) {
            require(
                    db.fetchOne(
                                    "select 1 from iam.phone where digest=? and status<>'released'",
                                    target)
                            == null,
                    CONFLICT);
            db.execute(
                    "update iam.auth_attempt set phone=? where id=?",
                    crypto.seal("new" + f.id(), bytes(number)),
                    f.id());
        }
        authorizations.step(f, step);
        db.execute(
                "update iam.challenge set revoked_at=now() where (target_hash=? or authorization_id=?) and purpose=? and revoked_at is null",
                target,
                f.id(),
                purpose);
        String code = String.format(Locale.ROOT, "%06d", RNG.nextInt(1000000));
        UUID challenge =
                db.fetchSingle(
                                """
                                insert into iam.challenge(authorization_id,type,purpose,target_hash,digest,expires_at)
                                values(?,'sms',?,?,?,now()+interval '5 minutes') returning id
                                """,
                                f.id(),
                                purpose,
                                target,
                                crypto.digest("sms" + f.id(), code))
                        .get(0, UUID.class);
        if (deliver)
            db.execute(
                    "insert into notify.sms(challenge_id,template,payload) values(?,?,?)",
                    challenge,
                    purpose,
                    crypto.seal("sms" + challenge, bytes(number + " " + code)));
        return new Sent(challenge, 60, 300, f.id());
    }

    Attempt verify(SmsVerifyRequest m, String expected) {
        Attempt f = authorizations.lock(m.authorizationId());
        f.expect(expected);
        var result =
                db.fetchOne(
                        """
                        update iam.challenge set attempts=attempts+1,
                        used_at=case when digest=? or attempts>=4 then now() end
                        where id=? and authorization_id=? and purpose=? and used_at is null and revoked_at is null and expires_at>clock_timestamp()
                        returning digest
                        """,
                        crypto.digest("sms" + f.id(), m.code()),
                        m.challengeId(),
                        f.id(),
                        f.scene().equals("phone") ? f.step() : f.scene());
        if (result == null
                || f.account() == null
                || !java.security.MessageDigest.isEqual(
                        result.get(0, byte[].class), crypto.digest("sms" + f.id(), m.code()))) {
            audit.write(f.account(), "sms", "failed");
            throw new ApiFailure(INVALID_SMS);
        }
        return f;
    }
}
