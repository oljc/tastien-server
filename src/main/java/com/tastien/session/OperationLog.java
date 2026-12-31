package com.tastien.session;

import java.util.Map;
import java.util.UUID;
import org.jooq.DSLContext;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

@Service
record OperationLog(DSLContext db) {
    private static final JsonMapper JSON = JsonMapper.builder().build();

    void write(
            SessionIdentity actor,
            String action,
            String type,
            Object id,
            UUID org,
            UUID related,
            Map<String, ?> before,
            Map<String, ?> after) {
        db.execute(
                """
                insert into platform.operation_log(action,target_type,target_id,actor_id,membership_id,
                    organization_id,related_organization_id,result,before_data,after_data,trace_id)
                values(?,?,?,?,?,?,?,'ok',?::jsonb,?::jsonb,?)
                """,
                action,
                type,
                id.toString(),
                actor.accountId(),
                actor.identityId(),
                org,
                related,
                before == null ? null : JSON.writeValueAsString(before),
                after == null ? null : JSON.writeValueAsString(after),
                MDC.get("traceId"));
    }

    void failure(SessionIdentity actor, String route, int status) {
        UUID org = actor.me() == null ? null : actor.me().currentOrganization().id();
        db.execute(
                """
                insert into platform.operation_log(action,target_type,target_id,actor_id,membership_id,
                    organization_id,result,reason_code,trace_id)
                values('management.failure','endpoint',?,?,?,?,?,?,?)
                """,
                route,
                actor.accountId(),
                actor.identityId(),
                org,
                status == 403 ? "denied" : "error",
                Integer.toString(status),
                MDC.get("traceId"));
    }
}
