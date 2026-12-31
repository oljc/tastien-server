package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.Protocol.*;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.session.SessionService.Login;
import com.tastien.web.*;
import jakarta.servlet.http.*;
import jakarta.validation.Valid;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
// A rejected login must commit nonce consumption, rate limits and audit entries.
@Transactional(noRollbackFor = ApiFailure.class)
class AuthController {
    private final CryptoService crypto;
    private final AuthorizationService authorizations;
    private final PasswordService passwords;
    private final SmsService sms;
    private final SessionService sessions;
    private final SigningRegistration registrations;

    AuthController(
            CryptoService crypto,
            AuthorizationService authorizations,
            PasswordService passwords,
            SmsService sms,
            SessionService sessions,
            SigningRegistration registrations) {
        this.crypto = crypto;
        this.authorizations = authorizations;
        this.passwords = passwords;
        this.sms = sms;
        this.sessions = sessions;
        this.registrations = registrations;
    }

    @PostMapping("/auth/bootstrap")
    ApiResponse<Keys> bootstrap(
            @Valid @RequestBody BootstrapRequest body, HttpServletRequest request) {
        authorizations.limit("bootstrap", authorizations.ip(), 60, 30);
        registrations.web(request, body);
        return ok(keys());
    }

    @PostMapping("/auth/app/bootstrap")
    ApiResponse<AppKeys> appBootstrap(
            @Valid @RequestBody BootstrapRequest body, HttpServletRequest request) {
        authorizations.limit("bootstrap", authorizations.ip(), 60, 30);
        var registration = registrations.app(request, body);
        var keys = keys();
        return ok(new AppKeys(keys.kid(), keys.n(), keys.e(), registration));
    }

    private Keys keys() {
        var key = crypto.encryptionPublicKey();
        return new Keys(
                key.getKeyID(), key.getModulus().toString(), key.getPublicExponent().toString());
    }

    @PostMapping("/auth/captcha")
    ApiResponse<Challenge> createCaptcha() {
        return ok(sms.image());
    }

    @PostMapping("/auth/login")
    ApiResponse<Login> login(@Valid @RequestBody LoginRequest m) {
        if (m.code() != null) {
            check(
                    m.username() == null
                            && m.password() == null
                            && m.code() != null
                            && m.challengeId() != null
                            && m.scene() == null
                            && m.captcha() == null);
            var f =
                    sms.verify(
                            new SmsVerifyRequest(
                                    m.authorizationId(),
                                    m.challengeId(),
                                    authorizations.decrypt(m.code(), "login.code")),
                            "login.sms");
            authorizations.complete(f);
            return ok(sessions.login(f.account(), f.client(), "sms"));
        }
        check(
                m.username() != null
                        && m.password() != null
                        && m.captcha() != null
                        && m.code() == null
                        && m.challengeId() == null
                        && m.authorizationId() == null
                        && (m.scene() == null || "recover".equals(m.scene())));
        try {
            return ok(
                    passwords.login(
                            m.scene() == null ? "login" : m.scene(),
                            authorizations.decrypt(m.password(), "login.password:" + m.username()),
                            m));
        } catch (ApiFailure failure) {
            if (failure.error == ApiError.INVALID_CAPTCHA
                    || failure.error == ApiError.INVALID_CREDENTIALS) {
                Challenge image;
                try {
                    image = sms.image();
                } catch (ApiFailure limited) {
                    throw failure;
                }
                throw new ApiFailure(failure.error, image);
            }
            throw failure;
        }
    }

    @PostMapping("/auth/verify")
    ApiResponse<Login> verifyPassword(@Valid @RequestBody VerifyRequest m) {
        check("change".equals(m.scene()) || "phone".equals(m.scene()));
        return ok(
                passwords.login(
                        m.scene(),
                        authorizations.decrypt(
                                m.password(), "verifyPassword.password:" + m.scene()),
                        null));
    }

    @PostMapping("/auth/password/set")
    ApiResponse<Next> setPassword(@Valid @RequestBody SetPasswordRequest m) {
        return ok(
                passwords.save(
                        new SetPasswordRequest(
                                m.authorizationId(),
                                authorizations.decrypt(m.grant(), "setPassword.grant"),
                                authorizations.decrypt(m.password(), "setPassword.password"))));
    }

    @PostMapping("/auth/sms/send")
    ApiResponse<Sent> sendSms(@Valid @RequestBody SmsSendRequest m) {
        return ok(
                sms.send(
                        new SmsSendRequest(
                                m.authorizationId(),
                                m.scene(),
                                m.phone(),
                                m.captcha(),
                                m.grant() == null
                                        ? null
                                        : authorizations.decrypt(m.grant(), "sendSms.grant"))));
    }

    private ApiResponse<Grant> verify(SmsVerifyRequest body, String action, String step) {
        var f = sms.verify(decodeCode(body, action), step);
        return ok(authorizations.grant(f, f.account(), "password", "password"));
    }

    @PostMapping("/auth/activate/verify")
    ApiResponse<Grant> verifyActivation(@Valid @RequestBody SmsVerifyRequest body) {
        return verify(body, "verifyActivation", "activate.sms");
    }

    @PostMapping("/auth/reset/verify")
    ApiResponse<Grant> verifyReset(@Valid @RequestBody SmsVerifyRequest body) {
        return verify(body, "verifyReset", "reset.sms");
    }

    @PostMapping("/auth/recover/verify")
    ApiResponse<Grant> verifyRecovery(@Valid @RequestBody SmsVerifyRequest body) {
        return verify(body, "verifyRecovery", "recover.sms");
    }

    @PostMapping("/me/phone/start")
    ApiResponse<Next> startPhone(@Valid @RequestBody AuthorizeRequest m) {
        var f = authorizations.lock(m.authorizationId());
        f.expect("phone.phone");
        authorizations.authorize(f, authorizations.decrypt(m.grant(), "startPhone.grant"), "phone");
        authorizations.step(f, "old");
        return ok(new Next("old"));
    }

    @PostMapping("/me/phone/verify")
    ApiResponse<Next> verifyPhone(@Valid @RequestBody SmsVerifyRequest body) {
        var f = sms.verify(decodeCode(body, "verifyPhone"), "phone.oldCode");
        authorizations.step(f, "new");
        return ok(new Next("new"));
    }

    @PostMapping("/me/phone/finish")
    ApiResponse<Next> finishPhone(@Valid @RequestBody SmsVerifyRequest body) {
        var f = sms.verify(decodeCode(body, "finishPhone"), "phone.newCode");
        sms.replace(f);
        sessions.revokeAll(f.account(), "phone");
        authorizations.complete(f);
        sessions.clearBrowser();
        return ok(new Next("login"));
    }

    private SmsVerifyRequest decodeCode(SmsVerifyRequest body, String action) {
        return new SmsVerifyRequest(
                body.authorizationId(),
                body.challengeId(),
                authorizations.decrypt(body.code(), action + ".code"));
    }

    @PostMapping("/auth/refresh")
    ApiResponse<Login> refreshToken(@Valid @RequestBody RefreshRequest m) {
        return ok(
                sessions.refresh(
                        authorizations.decrypt(m.refreshToken(), "refreshToken.refreshToken")));
    }
}
