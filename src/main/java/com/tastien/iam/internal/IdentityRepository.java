package com.tastien.iam.internal;

import static com.tastien.iam.internal.db.Tables.ACCOUNT;
import static com.tastien.iam.internal.db.Tables.MEMBERSHIP;
import static com.tastien.iam.internal.db.Tables.MEMBERSHIP_ROLE;
import static com.tastien.iam.internal.db.Tables.ORGANIZATION;
import static com.tastien.iam.internal.db.Tables.PERMISSION;
import static com.tastien.iam.internal.db.Tables.ROLE;
import static com.tastien.iam.internal.db.Tables.ROLE_PERMISSION;
import static org.jooq.Records.mapping;
import static org.jooq.impl.DSL.field;
import static org.jooq.impl.DSL.row;

import com.tastien.iam.Me;
import com.tastien.iam.internal.AccessScope.Grant;
import com.tastien.iam.internal.AccessScope.Operation;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.jooq.Condition;
import org.jooq.DSLContext;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Repository;

@Repository
public class IdentityRepository {
    private static final Condition ACTIVE =
            ACCOUNT.STATUS
                    .eq("active")
                    .and(ACCOUNT.ENABLED.isTrue())
                    .and(ACCOUNT.MFA_REQUIRED.isFalse());
    private static final Operation VIEW_CONTEXT = new Operation("session", "session:context:view");

    private final DSLContext db;

    public IdentityRepository(DSLContext db) {
        this.db = db;
    }

    private record AccountContext(Me.User user, long version) {}

    public Optional<Me> context(UUID userId, @Nullable UUID organizationId) {
        return context(userId, organizationId, null);
    }

    public Optional<Me> context(UUID userId, @Nullable UUID organizationId, @Nullable UUID roleId) {
        var account =
                db.select(
                                row(
                                                ACCOUNT.ID,
                                                ACCOUNT.USERNAME,
                                                ACCOUNT.NICKNAME,
                                                ACCOUNT.AVATAR,
                                                ACCOUNT.EMPLOYEE_ID)
                                        .mapping(Me.User::new),
                                ACCOUNT.AUTHORIZATION_VERSION)
                        .from(ACCOUNT)
                        .where(ACCOUNT.ID.eq(userId).and(ACTIVE))
                        .fetchOne(mapping(AccountContext::new));
        if (account == null) {
            return Optional.empty();
        }

        var bindings = activeBindings(userId);
        var scope = new AccessScope(bindings.stream().map(Binding::grant).toList());
        var organizations =
                bindings.stream()
                        .map(Binding::organization)
                        .distinct()
                        .filter(org -> scope.allows(VIEW_CONTEXT, org.id()))
                        .toList();
        return organizations.stream()
                .filter(org -> organizationId == null || org.id().equals(organizationId))
                .findFirst()
                .map(current ->
                        new Me(
                                account.user(),
                                organizations,
                                current,
                                bindings.stream()
                                        .filter(b ->
                                                b.organization().equals(current)
                                                        && (roleId == null
                                                                || b.role().id().equals(roleId)))
                                        .map(Binding::role)
                                        .distinct()
                                        .toList(),
                                roleId == null
                                        ? scope.permissionsAt(current.id())
                                        : new AccessScope(
                                                        bindings.stream()
                                                                .filter(b ->
                                                                        b.role()
                                                                                .id()
                                                                                .equals(roleId))
                                                                .map(Binding::grant)
                                                                .toList())
                                                .permissionsAt(current.id()),
                                List.of(),
                                account.version()));
    }

    private record Binding(
            Me.Organization organization, Me.Role role, Operation operation, boolean denied) {
        Grant grant() {
            return new Grant(operation, organization.id(), denied);
        }
    }

    private List<Binding> activeBindings(UUID userId) {
        var now = field("clock_timestamp()", java.time.OffsetDateTime.class);
        return db.select(
                        row(ORGANIZATION.ID, ORGANIZATION.NAME, ORGANIZATION.TYPE, MEMBERSHIP.ID)
                                .mapping(Me.Organization::new),
                        row(ROLE.ID, ROLE.CODE, ROLE.NAME).mapping(Me.Role::new),
                        row(PERMISSION.RESOURCE_TYPE, PERMISSION.CODE).mapping(Operation::new),
                        ROLE_PERMISSION.DENIED)
                .from(MEMBERSHIP)
                .join(MEMBERSHIP_ROLE)
                .on(MEMBERSHIP_ROLE.ACCOUNT_ID.eq(MEMBERSHIP.ACCOUNT_ID))
                .and(MEMBERSHIP_ROLE.ORGANIZATION_ID.eq(MEMBERSHIP.ORGANIZATION_ID))
                .join(ORGANIZATION)
                .on(ORGANIZATION.ID.eq(MEMBERSHIP.ORGANIZATION_ID))
                .join(ROLE)
                .on(ROLE.ID.eq(MEMBERSHIP_ROLE.ROLE_ID))
                .join(ROLE_PERMISSION)
                .on(ROLE_PERMISSION.ROLE_ID.eq(ROLE.ID))
                .join(PERMISSION)
                .on(PERMISSION.CODE.eq(ROLE_PERMISSION.PERMISSION_CODE))
                .where(MEMBERSHIP.ACCOUNT_ID.eq(userId))
                .and(ORGANIZATION.ENABLED.isTrue())
                .and(ROLE.ENABLED.isTrue())
                .and(
                        org.jooq.impl.DSL.condition(
                                "iam.permission.enabled and iam.membership.revoked_at is null"))
                .and(MEMBERSHIP.VALID_FROM.le(now))
                .and(MEMBERSHIP.VALID_UNTIL.isNull().or(MEMBERSHIP.VALID_UNTIL.gt(now)))
                .orderBy(ORGANIZATION.ID, ROLE.ID)
                .fetch(mapping(Binding::new));
    }
}
