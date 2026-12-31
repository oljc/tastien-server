package com.tastien.iam;

import java.util.UUID;
import org.jooq.Condition;
import org.jooq.DSLContext;
import org.jooq.Field;
import org.jooq.impl.DSL;
import org.springframework.stereotype.Service;

/** Live authorization scoped to the selected membership. API inputs never supply grants. */
@Service
public class ResourceAuthorization {
    private static final String SCOPE =
            """
            with recursive inputs as materialized (
                select {0}::uuid account_id, {1}::uuid membership_id, {2}::text permission,
                       {3}::uuid target, {4}::uuid current_role, clock_timestamp() checked_at
            ), grants as (
                select m.organization_id, rp.role_id, rp.scope, rp.denied
                  from inputs i join iam.membership m on m.id=i.membership_id and m.account_id=i.account_id
                  join iam.account a on a.id=m.account_id
                  join iam.organization o on o.id=m.organization_id and o.enabled
                  join iam.membership_role mr on mr.account_id=m.account_id and mr.organization_id=m.organization_id
                  join iam.role r on r.id=mr.role_id and r.enabled
                  join iam.role_permission rp on rp.role_id=r.id and rp.permission_code=i.permission
                  join iam.permission p on p.code=rp.permission_code and p.enabled
                 where (i.current_role is null or r.id=i.current_role)
                   and a.status='active' and a.enabled and not a.mfa_required
                   and m.revoked_at is null and m.valid_from<=i.checked_at
                   and (m.valid_until is null or m.valid_until>i.checked_at)
            ), tree(id) as (
                select organization_id from grants where scope='subtree'
                union
                select o.id from iam.organization o join tree t on o.parent_id=t.id and o.enabled
            ), matching as (
                select g.denied from grants g cross join inputs i
                where g.scope='all'
                   or (g.scope='current' and g.organization_id=i.target)
                   or (g.scope='subtree' and i.target in (select id from tree))
                   or (g.scope='selected' and exists (
                       select from iam.role_permission_org s where s.role_id=g.role_id
                         and s.permission_code=i.permission and s.organization_id=i.target
                   ))
                   or exists (
                       select from iam.organization_relation rel
                       join iam.organization target on target.id=rel.target_id and target.enabled
                       where rel.source_id=g.organization_id and rel.target_id=i.target
                         and rel.type=case g.scope when 'owned_stores' then 'operates'
                             when 'managed_stores' then 'manages' when 'food_stores' then 'food_safety'
                             when 'supplied_stores' then 'supplies' end
                         and rel.valid_from<=i.checked_at
                         and (rel.valid_until is null or rel.valid_until>i.checked_at)
                   )
            )
            select coalesce(bool_or(not denied),false) and not coalesce(bool_or(denied),false)
            from matching
            """;

    private final DSLContext db;

    public ResourceAuthorization(DSLContext db) {
        this.db = db;
    }

    public Condition scope(UUID account, UUID membership, String permission, Field<UUID> target) {
        return scope(account, membership, null, permission, target);
    }

    public Condition scope(
            UUID account, UUID membership, UUID role, String permission, Field<UUID> target) {
        return DSL.condition(
                "(" + SCOPE + ")",
                DSL.val(account),
                DSL.val(membership),
                DSL.val(permission),
                target,
                DSL.val(role));
    }

    public boolean allows(UUID account, UUID membership, String permission, UUID organization) {
        return allows(account, membership, null, permission, organization);
    }

    public boolean allows(
            UUID account, UUID membership, UUID role, String permission, UUID organization) {
        return Boolean.TRUE.equals(
                db.select(
                                DSL.field(
                                        scope(
                                                account,
                                                membership,
                                                role,
                                                permission,
                                                DSL.val(organization))))
                        .fetchSingle()
                        .value1());
    }

    /** Locks must be acquired in the caller's transaction, before rereading session and scope. */
    public void lockRevision(boolean exclusive) {
        db.fetchSingle(
                "select revision from iam.authz_revision where id=1 "
                        + (exclusive ? "for update" : "for share"));
    }

    public long revision() {
        return db.fetchSingle("select revision from iam.authz_revision where id=1")
                .get(0, long.class);
    }

    public void changed() {
        db.execute("update iam.authz_revision set revision=revision+1 where id=1");
    }
}
