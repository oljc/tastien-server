package com.tastien.session;

import static com.tastien.web.ApiError.SESSION_EXPIRED;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.iam.ResourceAuthorization;
import com.tastien.web.ApiFailure;
import com.tastien.web.ApiResponse;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.jooq.DSLContext;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.async.DeferredResult;

@Service
class SessionChanges {
    private record Watch(UUID sessionId, long context, long authorization) {}

    private final DSLContext db;
    private final ResourceAuthorization resources;
    private final ConcurrentHashMap<DeferredResult<ApiResponse<Boolean>>, Watch> pending =
            new ConcurrentHashMap<>();

    SessionChanges(DSLContext db, ResourceAuthorization resources) {
        this.db = db;
        this.resources = resources;
    }

    DeferredResult<ApiResponse<Boolean>> after(
            SessionIdentity actor, long context, long authorization) {
        var result = new DeferredResult<ApiResponse<Boolean>>(25000L, ok(false));
        if (actor.contextVersion() != context || resources.revision() != authorization) {
            result.setResult(ok(true));
            return result;
        }
        var watch = new Watch(actor.id(), context, authorization);
        pending.put(result, watch);
        result.onCompletion(() -> pending.remove(result));
        return result;
    }

    @Scheduled(fixedDelay = 1000)
    void wakeChangedSessions() {
        if (pending.isEmpty()) return;
        long authorization = resources.revision();
        var versions =
                db.fetch(
                                """
                                select s.id,s.context_version from iam.session s join iam.account a on a.id=s.account_id
                                where s.id=any(?::uuid[]) and s.revoked_at is null and s.expires_at>clock_timestamp()
                                  and s.idle_until>clock_timestamp() and s.auth_version=a.auth_version
                                  and a.enabled and not a.mfa_required and a.status='active'
                                """,
                                (Object)
                                        pending.values().stream()
                                                .map(Watch::sessionId)
                                                .distinct()
                                                .toArray(UUID[]::new))
                        .intoMap("id", "context_version");
        pending.forEach((result, watch) -> {
            Object context = versions.get(watch.sessionId());
            if (context == null) result.setErrorResult(new ApiFailure(SESSION_EXPIRED));
            else if (!context.equals(watch.context()) || authorization != watch.authorization())
                result.setResult(ok(true));
        });
    }
}
