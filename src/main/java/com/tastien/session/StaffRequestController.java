package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.OffsetDateTime;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin/staff-requests")
@Transactional
class StaffRequestController {
    private final SessionService sessions;
    private final AdminController accounts;
    private final DSLContext db;
    private final OperationLog logs;

    StaffRequestController(
            SessionService sessions, AdminController accounts, DSLContext db, OperationLog logs) {
        this.sessions = sessions;
        this.accounts = accounts;
        this.db = db;
        this.logs = logs;
    }

    private static final String SELECT =
            """
            select id,type,status,organization_id,applicant_id,reviewer_id,account_id,reason,version,created_at
            from iam.staff_request
            """;

    record StaffRequestView(
            UUID id,
            String type,
            String status,
            UUID orgId,
            UUID applicantId,
            UUID reviewerId,
            UUID accountId,
            String reason,
            long version,
            OffsetDateTime createdAt) {}

    record StaffCreateRequest(
            @NotNull @Pattern(regexp = "onboard|disable|recover") String type,
            @NotNull UUID orgId,
            UUID accountId,
            @NotBlank @Size(max = 300) String reason) {}

    record StaffReviewRequest(@Positive long version, @NotNull Boolean approve) {}

    record StaffCompleteRequest(
            @Positive long version, String username, String name, String phone, String reviewRef) {}

    record StaffResult(StaffRequestView request, Protocol.Grant authorization) {}

    @GetMapping
    ApiResponse<List<StaffRequestView>> staffRequests() {
        var actor = sessions.management("iam:membership:view", false);
        return ok(
                db.fetch(
                                SELECT + " where {0} order by created_at desc,id desc",
                                sessions.resources()
                                        .scope(
                                                actor.accountId(),
                                                actor.identityId(),
                                                actor.roleId(),
                                                "iam:membership:view",
                                                field(name("organization_id"), UUID.class)))
                        .into(StaffRequestView.class));
    }

    @GetMapping("/{id}")
    ApiResponse<StaffRequestView> staffRequest(@PathVariable UUID id) {
        var actor = sessions.management("iam:membership:view", false);
        var request = get(id, false);
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:membership:view",
                                request.orgId()),
                ACCESS_DENIED);
        return ok(request);
    }

    @PostMapping
    ApiResponse<StaffRequestView> submitStaffRequest(@Valid @RequestBody StaffCreateRequest body) {
        var actor = sessions.management("iam:membership:edit", false);
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:membership:edit",
                                body.orgId()),
                ACCESS_DENIED);
        if (body.type().equals("onboard")) require(body.accountId() == null, VALIDATION_FAILED);
        else
            require(
                    body.accountId() != null
                            && db.fetchSingle(
                                            """
                                            select exists(select from iam.membership where account_id=? and organization_id=?
                                                and revoked_at is null and valid_from<=now() and (valid_until is null or valid_until>now()))
                                            """,
                                            body.accountId(),
                                            body.orgId())
                                    .get(0, boolean.class),
                    ACCESS_DENIED);
        var id =
                db.fetchSingle(
                                """
                                insert into iam.staff_request(type,organization_id,applicant_id,account_id,reason)
                                values(?,?,?,?,?) returning id
                                """,
                                body.type(),
                                body.orgId(),
                                actor.accountId(),
                                body.accountId(),
                                body.reason())
                        .get(0, UUID.class);
        logs.write(
                actor,
                "staff.submit",
                "staff",
                id,
                body.orgId(),
                null,
                null,
                Map.of("type", body.type()));
        return ok(get(id, false));
    }

    @PostMapping("/{id}/review")
    ApiResponse<StaffRequestView> reviewStaffRequest(
            @PathVariable UUID id, @Valid @RequestBody StaffReviewRequest body) {
        var actor = sessions.management("iam:membership:edit", true);
        var request = get(id, true);
        sessions.admin(accountOperation(request.type()));
        require(
                request.version() == body.version() && request.status().equals("submitted"),
                RESOURCE_CONFLICT);
        String status = body.approve() ? "approved" : "rejected";
        db.execute(
                """
                update iam.staff_request set status=?,reviewer_id=?,version=version+1,updated_at=now() where id=?
                """,
                status,
                actor.accountId(),
                id);
        logs.write(
                actor,
                "staff.review",
                "staff",
                id,
                request.orgId(),
                null,
                null,
                Map.of("status", status));
        return ok(get(id, false));
    }

    @PostMapping("/{id}/complete")
    ApiResponse<StaffResult> completeStaffRequest(
            @PathVariable UUID id, @Valid @RequestBody StaffCompleteRequest body) {
        var actor = sessions.management("iam:membership:edit", true);
        var request = get(id, true);
        require(
                request.version() == body.version() && request.status().equals("approved"),
                RESOURCE_CONFLICT);
        UUID account = request.accountId();
        Protocol.Grant grant = null;
        if (request.type().equals("onboard")) {
            var result =
                    accounts.createAccount(
                                    new Protocol.CreateRequest(
                                            body.username(),
                                            body.name(),
                                            body.phone(),
                                            request.orgId()))
                            .data();
            account = result.id();
            grant = result.authorization();
        } else {
            require(
                    db.fetchSingle(
                                    """
                                    select exists(select from iam.membership where account_id=? and organization_id=?
                                        and revoked_at is null and valid_from<=now() and (valid_until is null or valid_until>now()))
                                    """,
                                    account,
                                    request.orgId())
                            .get(0, boolean.class),
                    RESOURCE_CONFLICT);
            if (request.type().equals("disable")) accounts.disableAccount(account);
            else
                grant =
                        accounts.recoverAccount(
                                        account,
                                        new Protocol.IssueRequest(
                                                request.reason(), body.reviewRef()))
                                .data();
        }
        db.execute(
                """
                update iam.staff_request set account_id=?,status='completed',version=version+1,updated_at=now() where id=?
                """,
                account,
                id);
        logs.write(
                actor,
                "staff.complete",
                "staff",
                id,
                request.orgId(),
                null,
                null,
                Map.of("accountId", account));
        return ok(new StaffResult(get(id, false), grant));
    }

    @PostMapping("/{id}/cancel")
    ApiResponse<StaffRequestView> cancelStaffRequest(
            @PathVariable UUID id, @Valid @RequestBody DirectoryController.VersionRequest body) {
        var actor = sessions.management("iam:membership:edit", false);
        var request = get(id, true);
        require(
                request.applicantId().equals(actor.accountId())
                        && sessions.resources()
                                .allows(
                                        actor.accountId(),
                                        actor.identityId(),
                                        actor.roleId(),
                                        "iam:membership:edit",
                                        request.orgId()),
                ACCESS_DENIED);
        require(
                request.version() == body.version()
                        && Set.of("submitted", "approved").contains(request.status()),
                RESOURCE_CONFLICT);
        db.execute(
                "update iam.staff_request set status='cancelled',version=version+1,updated_at=now() where id=?",
                id);
        logs.write(actor, "staff.cancel", "staff", id, request.orgId(), null, null, null);
        return ok(get(id, false));
    }

    private String accountOperation(String type) {
        return type.equals("onboard") ? "create" : type;
    }

    private StaffRequestView get(UUID id, boolean lock) {
        return db.fetchOptional(SELECT + " where id=?" + (lock ? " for update" : ""), id)
                .map(row -> row.into(StaffRequestView.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }
}
