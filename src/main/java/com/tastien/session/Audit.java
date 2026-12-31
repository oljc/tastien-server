package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.UNREADABLE_REQUEST;

import com.tastien.web.ApiError;
import com.tastien.web.ApiFailure;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.UUID;
import org.jooq.DSLContext;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;

@Service
record Audit(
        DSLContext db,
        OperationLog operations,
        HttpServletRequest request,
        io.micrometer.core.instrument.MeterRegistry meters) {
    void write(UUID account, String event, String result) {
        String client = SessionService.app(request) ? "app" : "web";
        meters.counter(
                        "iam.events",
                        "event",
                        event.split(":", 2)[0],
                        "result",
                        result,
                        "client",
                        client)
                .increment();
        var actor = (SessionIdentity) request.getAttribute("iam");
        db.execute(
                "insert into iam.audit(account_id,session_id,operator_id,event,result,ip,client,trace_id) values(?,?,?,?,?,?::inet,?,?)",
                account,
                actor == null ? null : actor.id(),
                actor == null ? null : actor.accountId(),
                event,
                result,
                request.getRemoteAddr(),
                client,
                MDC.get("traceId"));
        if (actor != null
                && account != null
                && result.equals("ok")
                && request.getRequestURI().startsWith("/api/v1/admin/accounts")) {
            operations.write(
                    actor,
                    "account." + event,
                    "account",
                    account,
                    null,
                    null,
                    null,
                    Map.of("event", event));
        }
    }

    private static final String EVENTS =
            """
            select id,account_id,operator_id,event,result,host(ip),trace_id,created_at from iam.audit
            """;

    LogPage<SessionController.Event> events(
            boolean personal,
            int limit,
            String cursor,
            UUID account,
            String event,
            String result,
            String traceId) {
        require(limit >= 1 && limit <= 100, UNREADABLE_REQUEST);
        var key = LogPage.Cursor.parse(cursor);
        var rows =
                db.fetch(
                                EVENTS
                                        + """
                                        where (?::uuid is null or account_id=?)
                                          and (?::text is null or event=?)
                                          and (?::text is null or result=?)
                                          and (?::text is null or trace_id=?)
                                          and (?::timestamptz is null or (created_at,id)<(?,?))
                                        """
                                        + (personal
                                                ? " and event in ('login','logout','replay','loginStart')"
                                                : "")
                                        + " order by created_at desc,id desc limit ?",
                                account,
                                account,
                                event,
                                event,
                                result,
                                result,
                                traceId,
                                traceId,
                                key.time(),
                                key.time(),
                                key.id(),
                                limit + 1)
                        .into(SessionController.Event.class);
        return LogPage.of(rows, limit, row -> new LogPage.Cursor(row.createdAt(), row.id()));
    }

    SessionController.Event event(UUID id) {
        return db.fetchOptional(EVENTS + " where id=?", id)
                .map(row -> row.into(SessionController.Event.class))
                .orElseThrow(() -> new ApiFailure(ApiError.NOT_FOUND));
    }
}
