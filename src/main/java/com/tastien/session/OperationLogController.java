package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.ApiFailure;
import com.tastien.web.ApiResponse;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.jooq.Condition;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin/operation-logs")
@Transactional
class OperationLogController {
    private final SessionService sessions;
    private final DSLContext db;

    OperationLogController(SessionService sessions, DSLContext db) {
        this.sessions = sessions;
        this.db = db;
    }

    record OperationEvent(
            UUID id,
            String action,
            String targetType,
            String targetId,
            UUID actorId,
            UUID membershipId,
            UUID orgId,
            UUID relatedOrgId,
            String result,
            String reasonCode,
            String beforeData,
            String afterData,
            String traceId,
            OffsetDateTime createdAt) {}

    private static final String SELECT =
            """
            select id,action,target_type,target_id,actor_id,membership_id,organization_id,related_organization_id,
                result,reason_code,before_data::text,after_data::text,trace_id,created_at
            from platform.operation_log
            """;

    @GetMapping
    ApiResponse<LogPage<OperationEvent>> operationLogs(
            @RequestParam(defaultValue = "20") int limit,
            @RequestParam(required = false) String cursor,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) UUID actorId,
            @RequestParam(required = false) UUID orgId,
            @RequestParam(required = false) String traceId,
            @RequestParam(required = false) String targetId,
            @RequestParam(required = false) String result) {
        require(limit >= 1 && limit <= 100, UNREADABLE_REQUEST);
        var actor = sessions.management("platform:audit:view", false);
        var key = LogPage.Cursor.parse(cursor);
        var filter = scope(actor);
        if (action != null) filter = filter.and(condition("action=?", action));
        if (actorId != null) filter = filter.and(condition("actor_id=?", actorId));
        if (orgId != null) filter = filter.and(condition("organization_id=?", orgId));
        if (targetId != null) filter = filter.and(condition("target_id=?", targetId));
        if (traceId != null) filter = filter.and(condition("trace_id=?", traceId));
        if (result != null) filter = filter.and(condition("result=?", result));
        if (key.time() != null)
            filter = filter.and(condition("(created_at,id)<(?,?)", key.time(), key.id()));
        var rows =
                db.fetch(
                                SELECT + " where {0} order by created_at desc,id desc limit {1}",
                                filter,
                                val(limit + 1))
                        .into(OperationEvent.class);
        return ok(LogPage.of(rows, limit, row -> new LogPage.Cursor(row.createdAt(), row.id())));
    }

    @GetMapping("/{id}")
    ApiResponse<OperationEvent> operationLog(@PathVariable UUID id) {
        var actor = sessions.management("platform:audit:view", false);
        return ok(
                db.fetchOptional(SELECT + " where id={0} and ({1})", val(id), scope(actor))
                        .map(row -> row.into(OperationEvent.class))
                        .orElseThrow(() -> new ApiFailure(NOT_FOUND)));
    }

    private Condition scope(SessionIdentity actor) {
        var org = field(name("organization_id"), UUID.class);
        var related = field(name("related_organization_id"), UUID.class);
        var visible =
                org.isNotNull()
                        .and(
                                sessions.resources()
                                        .scope(
                                                actor.accountId(),
                                                actor.identityId(),
                                                actor.roleId(),
                                                "platform:audit:view",
                                                org))
                        .and(
                                related.isNull()
                                        .or(
                                                sessions.resources()
                                                        .scope(
                                                                actor.accountId(),
                                                                actor.identityId(),
                                                                actor.roleId(),
                                                                "platform:audit:view",
                                                                related)));
        if (sessions.resources()
                .allows(
                        actor.accountId(),
                        actor.identityId(),
                        actor.roleId(),
                        "platform:audit:global",
                        null)) return visible.or(org.isNull().and(related.isNull()));
        return visible;
    }
}
