package com.tastien.session;

import java.util.Arrays;
import java.util.UUID;
import org.jooq.DSLContext;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
@Profile("local")
record LocalAdminSeed(DSLContext db, Environment env) implements ApplicationRunner {
    // 仅供本地开发库首次初始化。使用与 PasswordService 相同参数的 Argon2id 摘要。
    private static final String HASH =
            "$argon2id$v=19$m=65536,t=3,p=1$93yYnWBEX1wZVM7MefXS5Q$4qDFwFM/TH7xsRqO52upQjE75nyc5ZxBhKZvJw7sUeA";

    @Override
    public void run(ApplicationArguments args) {
        if (!Arrays.equals(env.getActiveProfiles(), new String[] {"local"})
                || !env.getProperty("iam.local-admin.enabled", Boolean.class, true)
                || !"127.0.0.1".equals(env.getProperty("server.address"))
                || !env.getRequiredProperty("spring.datasource.url")
                        .matches(
                                "jdbc:postgresql://(localhost|127\\.0\\.0\\.1)(:[0-9]+)?/[A-Za-z0-9_-]+")) {
            return;
        }
        db.transaction(config -> createIfAbsent(config.dsl()));
    }

    private static void createIfAbsent(DSLContext tx) {
        var account =
                tx.fetchOne(
                        """
                        insert into iam.account(username,nickname,status,activated_at)
                        values ('tastien','超级管理员','active',now())
                        on conflict do nothing returning id
                        """);
        // 同名账号（含大小写差异）无论状态如何都不改密、不提权。
        if (account == null) return;
        var id = account.get(0, UUID.class);
        tx.execute(
                """
                with person as (
                    insert into iam.employee(employee_no,name)
                    select 'LOCAL-'||right(id::text,12),nickname from iam.account where id=? returning id
                )
                update iam.account set employee_id=person.id from person where iam.account.id=?
                """,
                id,
                id);
        var org =
                tx.fetchSingle(
                                """
                                insert into iam.organization(name,type) values ('塔斯汀总部','HQ') returning id
                                """)
                        .get(0, UUID.class);
        tx.execute(
                "insert into iam.credential(account_id,type,hash) values(?,'password',?)",
                id,
                HASH);
        tx.execute(
                """
                insert into iam.membership(account_id,organization_id,default_role_id)
                select ?,?,id from iam.role where code='SUPER_ADMIN' and enabled
                """,
                id,
                org);
        tx.execute(
                "insert into iam.membership_role(account_id,organization_id,role_id) select ?,?,id from iam.role where code='SUPER_ADMIN'",
                id,
                org);
    }
}
