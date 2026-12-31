package com.tastien.session;

import org.jooq.DSLContext;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
class OperationLogMaintenance {
    private final DSLContext db;
    private final int days;

    OperationLogMaintenance(
            DSLContext db, @Value("${platform.operation-log.retention-days:180}") int days) {
        if (days < 1)
            throw new IllegalArgumentException("Operation audit retention must be positive");
        this.db = db;
        this.days = days;
    }

    @Scheduled(fixedDelay = 3600000)
    void purgeExpiredOperations() {
        int count =
                db.execute(
                        """
                        delete from platform.operation_log where id in (
                            select id from platform.operation_log where created_at<now()-?*interval '1 day'
                            order by created_at limit 5000)
                        """,
                        days);
        if (count > 0)
            LoggerFactory.getLogger(getClass())
                    .info("Expired platform audit records removed count={}", count);
    }
}
