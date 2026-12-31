package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.SessionService.*;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.web.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.time.OffsetDateTime;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.request.async.DeferredResult;

@RestController
@RequestMapping("/api/v1")
@Transactional
class SessionController {
    final SessionService sessions;
    final DSLContext db;
    final Audit audit;

    final SessionChanges changes;

    SessionController(SessionService sessions, DSLContext db, Audit audit, SessionChanges changes) {
        this.sessions = sessions;
        this.db = db;
        this.audit = audit;
        this.changes = changes;
    }

    @GetMapping("/me")
    ApiResponse<Profile> getMe() {
        return ok(sessions.profile(sessions.current()));
    }

    @GetMapping("/me/changes")
    DeferredResult<ApiResponse<Boolean>> watchSessionChanges(
            @RequestParam long contextVersion, @RequestParam long authorizationVersion) {
        return changes.after(sessions.current(), contextVersion, authorizationVersion);
    }

    record SelectRequest(
            @NotNull UUID identityId, @org.jspecify.annotations.Nullable UUID roleId) {}

    @PutMapping("/me/identity")
    ApiResponse<Profile> selectIdentity(@Valid @RequestBody SelectRequest body) {
        return ok(sessions.select(body.identityId(), body.roleId()));
    }

    @GetMapping("/me/security")
    ApiResponse<Account> security() {
        return ok(sessions.profile(sessions.current()).account());
    }

    @GetMapping("/me/sessions")
    ApiResponse<List<Device>> devices() {
        return ok(sessions.devices(sessions.current().accountId()));
    }

    @DeleteMapping("/me/sessions/{id}")
    ApiResponse<Boolean> removeDevice(@PathVariable UUID id) {
        var s = sessions.current();
        require(
                db.execute(
                                "update iam.session set revoked_at=now(),reason='remove' where id=? and account_id=? and revoked_at is null",
                                id,
                                s.accountId())
                        == 1,
                ACCESS_DENIED);
        if (id.equals(s.id())) sessions.clearBrowser();
        audit.write(s.accountId(), "removeDevice", "ok");
        return ok(true);
    }

    @DeleteMapping("/me/sessions")
    ApiResponse<Boolean> logoutAll() {
        sessions.revokeAll(sessions.current().accountId(), "logoutAll");
        sessions.clearBrowser();
        return ok(true);
    }

    @PostMapping("/auth/logout")
    ApiResponse<Boolean> logout() {
        var s = sessions.current();
        sessions.revoke(s.id(), "logout");
        sessions.clearBrowser();
        audit.write(s.accountId(), "logout", "ok");
        return ok(true);
    }

    record Event(
            UUID id,
            UUID accountId,
            UUID operatorId,
            String event,
            String result,
            String ip,
            String traceId,
            OffsetDateTime createdAt) {}

    @GetMapping("/me/logins")
    ApiResponse<LogPage<Event>> logins(
            @RequestParam(defaultValue = "20") int limit,
            @RequestParam(required = false) String cursor) {
        return ok(
                audit.events(
                        true, limit, cursor, sessions.current().accountId(), null, null, null));
    }
}
