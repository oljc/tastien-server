package com.tastien.session;

import jakarta.validation.constraints.*;
import java.util.UUID;

public final class Protocol {
    public record BootstrapRequest(@NotBlank String crv, @NotBlank String x, @NotBlank String y) {}

    public record Keys(String kid, String n, String e) {}

    public record AppKeys(String kid, String n, String e, String registration) {}

    public record Challenge(String captchaImage, int captchaExpiresIn) {}

    public record Sent(UUID challengeId, int retryAfter, int expiresIn, UUID authorizationId) {}

    public record Grant(String grant, String next, int expiresIn, UUID authorizationId) {}

    public record Next(String next) {}

    public record LoginRequest(
            String scene,
            String username,
            String password,
            String captcha,
            UUID challengeId,
            String code,
            UUID authorizationId) {
        @Override
        public String toString() {
            return "[redacted]";
        }
    }

    public record VerifyRequest(String scene, String password) {
        @Override
        public String toString() {
            return "[redacted]";
        }
    }

    public record SetPasswordRequest(UUID authorizationId, String grant, String password) {
        @Override
        public String toString() {
            return "[redacted]";
        }
    }

    public record SmsSendRequest(
            UUID authorizationId, String scene, String phone, String captcha, String grant) {}

    public record SmsVerifyRequest(UUID authorizationId, UUID challengeId, String code) {}

    public record AuthorizeRequest(UUID authorizationId, String grant) {}

    public record RefreshRequest(String refreshToken) {}

    public record IssueRequest(String reason, String reviewRef) {}

    public record CreateRequest(String username, String name, String phone, UUID orgId) {}
}
