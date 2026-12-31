package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.Protocol.*;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.web.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
class AdminController {
    final DSLContext db;
    final AuthorizationService authorizations;
    final SessionService sessions;
    final SmsService sms;
    final Audit audit;

    AdminController(
            DSLContext db,
            AuthorizationService authorizations,
            SessionService sessions,
            SmsService sms,
            Audit audit) {
        this.db = db;
        this.authorizations = authorizations;
        this.sessions = sessions;
        this.sms = sms;
        this.audit = audit;
    }

    record Summary(
            UUID id, String username, String name, String phoneMask, String status, long version) {}

    record EditRequest(@NotBlank @Size(max = 100) String name, @Positive long version) {}

    record Created(UUID id, Grant authorization) {}

    record Unit(UUID id, String name) {}

    private static final String ACCOUNT_FROM =
            " from iam.account a left join iam.phone p on p.account_id=a.id and p.status<>'released' ";
    private static final String SUMMARY =
            "select a.id,a.username,a.nickname,'*******'||p.tail,a.status,a.version" + ACCOUNT_FROM;

    @GetMapping("/accounts")
    ApiResponse<Page<Summary>> accounts(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "20") int pageSize,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) UUID orgId,
            @RequestParam(defaultValue = "-createdAt") String sort) {
        sessions.admin("view");
        require(page > 0 && pageSize >= 1 && pageSize <= 100, UNREADABLE_REQUEST);
        String order =
                switch (sort) {
                    case "name" -> "a.nickname, a.id";
                    case "-name" -> "a.nickname desc, a.id desc";
                    case "createdAt" -> "a.created_at, a.id";
                    case "-createdAt" -> "a.created_at desc, a.id desc";
                    default -> throw new ApiFailure(UNREADABLE_REQUEST);
                };
        var match =
                """
                where (?::text is null or strpos(lower(a.username),lower(?::text))>0
                       or strpos(lower(a.nickname),lower(?::text))>0)
                  and (?::text is null or a.status=?)
                  and (?::uuid is null or exists (
                      select from iam.membership m where m.account_id=a.id and m.organization_id=?
                          and m.revoked_at is null and m.valid_from<=now()
                          and (m.valid_until is null or m.valid_until>now())))
                """;
        var total =
                db.fetchSingle(
                                "select count(*)" + ACCOUNT_FROM + match,
                                keyword,
                                keyword,
                                keyword,
                                status,
                                status,
                                orgId,
                                orgId)
                        .get(0, long.class);
        var accounts =
                db.fetch(
                                SUMMARY + match + "order by " + order + " limit ? offset ?",
                                keyword,
                                keyword,
                                keyword,
                                status,
                                status,
                                orgId,
                                orgId,
                                pageSize,
                                (long) (page - 1) * pageSize)
                        .into(Summary.class);
        return ok(new Page<>(accounts, page, pageSize, total));
    }

    @GetMapping("/units")
    ApiResponse<List<Unit>> units() {
        sessions.admin("create");
        return ok(
                db.fetch("select id,name from iam.organization where enabled order by name")
                        .into(Unit.class));
    }

    @GetMapping("/accounts/{id}")
    ApiResponse<Summary> account(@PathVariable UUID id) {
        sessions.admin("view");
        return ok(
                db.fetchOptional(SUMMARY + "where a.id=?", id)
                        .map(r -> r.into(Summary.class))
                        .orElseThrow(() -> new ApiFailure(ACCESS_DENIED)));
    }

    @PostMapping("/accounts")
    ApiResponse<Created> createAccount(@Valid @RequestBody CreateRequest m) {
        var actor = sessions.admin("create");
        sessions.admin("password");
        var f = authorizations.begin("issue");
        f.expect("issue.start");
        require(
                m.username() != null
                        && m.username().matches("[A-Za-z0-9_.-]{4,64}")
                        && m.name() != null
                        && !m.name().isBlank()
                        && m.name().length() <= 100,
                UNREADABLE_REQUEST);
        UUID id =
                db.fetchSingle(
                                "insert into iam.account(username,nickname,created_by) values(?,?,?) returning id",
                                m.username().toLowerCase(Locale.ROOT),
                                m.name().strip(),
                                actor.accountId())
                        .get(0, UUID.class);
        sms.bind(id, phone(m.phone()), "reserved");
        if (m.orgId() != null) {
            require(
                    db.execute(
                                    "insert into iam.membership(account_id,organization_id) select ?,id from iam.organization where id=? and enabled",
                                    id,
                                    m.orgId())
                            == 1,
                    ACCESS_DENIED);
        }
        audit.write(id, "create", "ok");
        return ok(new Created(id, authorizations.grant(f, id, "temporary", "temporary")));
    }

    private String lock(UUID id, String permission) {
        var actor = sessions.admin(permission);
        require(!actor.accountId().equals(id), ACCESS_DENIED);
        var row =
                db.fetchOne(
                        "select status from iam.account where id=? and status<>'closed' for update",
                        id);
        require(row != null, ACCESS_DENIED);
        return row.get(0, String.class);
    }

    @PatchMapping("/accounts/{id}")
    ApiResponse<Boolean> editAccount(@PathVariable UUID id, @Valid @RequestBody EditRequest m) {
        lock(id, "edit");
        require(
                db.execute(
                                "update iam.account set nickname=?,version=version+1,updated_at=now() where id=? and version=?",
                                m.name().strip(),
                                id,
                                m.version())
                        == 1,
                RESOURCE_CONFLICT);
        audit.write(id, "edit", "ok");
        return ok(true);
    }

    @PostMapping("/accounts/{id}/password")
    ApiResponse<Grant> issuePassword(@PathVariable UUID id) {
        check(lock(id, "password").equals("pending"));
        var f = authorizations.begin("issue");
        f.expect("issue.start");
        check(sms.mask(id) != null);
        sessions.revokeAll(id, "reissue");
        db.execute(
                "update iam.credential set revoked_at=now() where account_id=? and revoked_at is null",
                id);
        return ok(authorizations.grant(f, id, "temporary", "temporary"));
    }

    @PostMapping("/accounts/{id}/recover")
    ApiResponse<Grant> recoverAccount(@PathVariable UUID id, @Valid @RequestBody IssueRequest m) {
        var status = lock(id, "recover");
        sessions.protectLastAdministrator(id);
        check(
                status.equals("active")
                        || status.equals("recovering")
                        || status.equals("pending") && sms.mask(id) == null);
        var f = authorizations.begin("issue");
        f.expect("issue.start");
        require(
                m.reason() != null
                        && !m.reason().isBlank()
                        && m.reviewRef() != null
                        && !m.reviewRef().isBlank(),
                UNREADABLE_REQUEST);
        db.execute(
                "update iam.recovery set status='cancelled' where account_id=? and status='pending'",
                id);
        db.execute(
                "update iam.credential set revoked_at=now() where account_id=? and type='recovery' and revoked_at is null",
                id);
        db.execute(
                "insert into iam.recovery(account_id,operator_id,status,reason,review_ref,expires_at) values(?,?,'pending',?,?,now()+interval '24 hours')",
                id,
                sessions.current().accountId(),
                m.reason(),
                m.reviewRef());
        db.execute(
                "update iam.account set status='recovering',version=version+1,updated_at=now() where id=?",
                id);
        sessions.revokeAll(id, "recover");
        return ok(authorizations.grant(f, id, "recovery", "recovery"));
    }

    @DeleteMapping("/accounts/{id}/recover")
    ApiResponse<Boolean> cancelRecovery(@PathVariable UUID id) {
        check(lock(id, "recover").equals("recovering"));
        db.execute(
                "update iam.recovery set status='cancelled' where account_id=? and status='pending'",
                id);
        db.execute(
                "update iam.account set status='disabled',enabled=false,disabled_at=now(),version=version+1,updated_at=now() where id=?",
                id);
        db.execute(
                "update iam.phone set status='released',released_at=now() where account_id=? and status<>'released'",
                id);
        db.execute(
                "update iam.credential set revoked_at=now() where account_id=? and revoked_at is null",
                id);
        sessions.revokeAll(id, "cancel");
        return ok(true);
    }

    @PostMapping("/accounts/{id}/disable")
    ApiResponse<Boolean> disableAccount(@PathVariable UUID id) {
        check(List.of("active", "pending").contains(lock(id, "disable")));
        sessions.protectLastAdministrator(id);
        db.execute(
                "update iam.account set status='disabled',enabled=false,disabled_at=now(),version=version+1,updated_at=now() where id=?",
                id);
        sessions.revokeAll(id, "disable");
        return ok(true);
    }

    @PostMapping("/accounts/{id}/enable")
    ApiResponse<Boolean> enableAccount(@PathVariable UUID id) {
        check(lock(id, "disable").equals("disabled"));
        db.execute(
                "update iam.account set status=case when activated_at is null or not exists(select 1 from iam.phone p where p.account_id=iam.account.id and p.status='verified') then 'pending' else 'active' end,enabled=true,disabled_at=null,version=version+1,updated_at=now() where id=?",
                id);
        audit.write(id, "enable", "ok");
        return ok(true);
    }

    @PostMapping("/accounts/{id}/close")
    ApiResponse<Boolean> closeAccount(@PathVariable UUID id) {
        lock(id, "close");
        sessions.protectLastAdministrator(id);
        db.execute(
                "update iam.account set status='closed',enabled=false,closed_at=now(),version=version+1,updated_at=now() where id=?",
                id);
        db.execute(
                "update iam.phone set status='released',released_at=now() where account_id=? and status<>'released'",
                id);
        db.execute(
                "update iam.credential set revoked_at=now() where account_id=? and revoked_at is null",
                id);
        sessions.revokeAll(id, "close");
        return ok(true);
    }

    @GetMapping("/accounts/{id}/sessions")
    ApiResponse<List<SessionService.Device>> accountDevices(@PathVariable UUID id) {
        sessions.admin("view");
        return ok(sessions.devices(id));
    }

    @DeleteMapping("/accounts/{id}/sessions")
    ApiResponse<Boolean> revokeSessions(@PathVariable UUID id) {
        lock(id, "revoke");
        sessions.revokeAll(id, "revoke");
        return ok(true);
    }

    @GetMapping("/auth/logs")
    ApiResponse<LogPage<SessionController.Event>> authLogs(
            @RequestParam(defaultValue = "20") int limit,
            @RequestParam(required = false) String cursor,
            @RequestParam(required = false) UUID accountId,
            @RequestParam(required = false) String event,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String traceId) {
        sessions.admin("audit");
        return ok(audit.events(false, limit, cursor, accountId, event, result, traceId));
    }

    @GetMapping("/auth/logs/{id}")
    ApiResponse<SessionController.Event> authLog(@PathVariable UUID id) {
        sessions.admin("audit");
        return ok(audit.event(id));
    }
}
