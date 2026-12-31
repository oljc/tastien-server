package com.tastien.session;

import java.util.UUID;
import org.jooq.DSLContext;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/** Deployment provisioning targets exactly the HQ membership approved by the operator. */
@Component
@ConditionalOnProperty("iam.platform-admin.identity-id")
record PlatformAdminProvisioning(DSLContext db, Environment environment)
        implements ApplicationRunner {
    @Override
    public void run(ApplicationArguments args) {
        var membership =
                UUID.fromString(environment.getRequiredProperty("iam.platform-admin.identity-id"));
        db.transaction(config -> {
            var tx = config.dsl();
            tx.fetchSingle("select revision from iam.authz_revision where id=1 for update");
            boolean valid =
                    tx.fetchSingle(
                                    """
                                    select exists(select from iam.membership m join iam.account a on a.id=m.account_id
                                        join iam.organization o on o.id=m.organization_id
                                        where m.id=? and o.type='HQ' and o.enabled and a.status='active'
                                          and a.enabled and not a.mfa_required and m.valid_until is null
                                          and m.revoked_at is null and m.valid_from<=clock_timestamp())
                                    """,
                                    membership)
                            .get(0, boolean.class);
            if (!valid)
                throw new IllegalStateException(
                        "Platform administrator requires an active permanent HQ identity");
            int granted =
                    tx.execute(
                            """
                            insert into iam.membership_role(account_id,organization_id,role_id)
                            select m.account_id,m.organization_id,r.id from iam.membership m cross join iam.role r
                            where m.id=? and r.code='SUPER_ADMIN' and r.enabled on conflict do nothing
                            """,
                            membership);
            if (granted == 1) {
                tx.execute("update iam.authz_revision set revision=revision+1 where id=1");
                tx.execute(
                        """
                        insert into platform.operation_log(action,target_type,target_id,membership_id,result)
                        values('platform.provision','membership',?,?,'ok')
                        """,
                        membership.toString(),
                        membership);
            }
        });
    }
}
