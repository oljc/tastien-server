package com.tastien.iam;

import static org.assertj.core.api.Assertions.assertThat;

import com.tastien.PostgresITSupport;
import java.util.UUID;
import org.jooq.DSLContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

class ResourceAuthorizationIT extends PostgresITSupport {
    @Autowired DSLContext db;
    @Autowired ResourceAuthorization authorization;

    @Test
    @Transactional
    void evaluatesOnlyActiveRelationsForTheRequestedOperationAndDenialWins() {
        var account =
                uuid(
                        "insert into iam.account(username,nickname,status) values('scope-fixture','范围验收','active') returning id");
        var operator =
                uuid(
                        "insert into iam.organization(name,type) values('加盟商甲','FRANCHISE') returning id");
        var own = uuid("insert into iam.organization(name,type) values('甲店','STORE') returning id");
        var other =
                uuid("insert into iam.organization(name,type) values('乙店','STORE') returning id");
        var membership =
                uuid(
                        "insert into iam.membership(account_id,organization_id) values(?,?) returning id",
                        account,
                        operator);
        var allowed =
                uuid(
                        "insert into iam.role(code,name) values('SCOPE_ALLOW','查看已经营门店') returning id");
        var denied =
                uuid("insert into iam.role(code,name) values('SCOPE_DENY','限制某门店') returning id");
        db.execute(
                "insert into iam.membership_role(account_id,organization_id,role_id) values(?,?,?),(?,?,?)",
                account,
                operator,
                allowed,
                account,
                operator,
                denied);
        db.execute(
                "insert into iam.role_permission(role_id,permission_code,scope) values(?,'store:profile:view','owned_stores')",
                allowed);
        db.execute(
                "insert into iam.organization_relation(type,source_id,target_id) values('operates',?,?)",
                operator,
                own);

        assertThat(authorization.allows(account, membership, "store:profile:view", own)).isTrue();
        assertThat(authorization.allows(account, membership, "store:profile:view", other))
                .isFalse();
        assertThat(authorization.allows(account, membership, "store:profile:edit", own)).isFalse();
        db.execute(
                "insert into iam.role_permission(role_id,permission_code,scope,denied) values(?,'store:profile:view','selected',true)",
                denied);
        db.execute(
                "insert into iam.role_permission_org(role_id,permission_code,organization_id) values(?,'store:profile:view',?)",
                denied,
                own);
        assertThat(authorization.allows(account, membership, "store:profile:view", own)).isFalse();
        db.execute("delete from iam.role_permission where role_id=?", denied);
        db.execute("update iam.membership set revoked_at=clock_timestamp() where id=?", membership);
        assertThat(authorization.allows(account, membership, "store:profile:view", own)).isFalse();
    }

    private UUID uuid(String statement, Object... params) {
        return db.fetchSingle(statement, params).get(0, UUID.class);
    }
}
