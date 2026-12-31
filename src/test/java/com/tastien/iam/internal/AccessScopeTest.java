package com.tastien.iam.internal;

import static org.assertj.core.api.Assertions.assertThat;

import com.tastien.iam.internal.AccessScope.Grant;
import com.tastien.iam.internal.AccessScope.Operation;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AccessScopeTest {
    private static final UUID EAST = UUID.randomUUID();
    private static final UUID SOUTH = UUID.randomUUID();
    private static final Operation VIEW = new Operation("store", "store:manage:view");
    private static final Operation EDIT = new Operation("store", "store:manage:update");

    @Test
    void nationwideViewDoesNotExpandRegionalEditPermission() {
        var scope =
                new AccessScope(
                        List.of(
                                new Grant(VIEW, EAST, false),
                                new Grant(VIEW, SOUTH, false),
                                new Grant(EDIT, EAST, false)));

        assertThat(scope.allows(VIEW, EAST)).isTrue();
        assertThat(scope.allows(VIEW, SOUTH)).isTrue();
        assertThat(scope.allows(EDIT, EAST)).isTrue();
        assertThat(scope.allows(EDIT, SOUTH)).isFalse();
        assertThat(scope.permissionsAt(SOUTH)).containsExactly(VIEW.permissionCode());
        assertThat(scope.allows(new Operation("warehouse", EDIT.permissionCode()), EAST)).isFalse();
    }

    @Test
    void explicitDenialWinsRegardlessOfRoleOrderAndOnlyForTheGivenScope() {
        var grants =
                List.of(
                        new Grant(EDIT, EAST, true),
                        new Grant(EDIT, EAST, false),
                        new Grant(EDIT, SOUTH, false),
                        new Grant(VIEW, EAST, false));

        for (var order : List.of(grants, grants.reversed())) {
            var scope = new AccessScope(order);
            assertThat(scope.allows(EDIT, EAST)).isFalse();
            assertThat(scope.allows(EDIT, SOUTH)).isTrue();
            assertThat(scope.permissionsAt(EAST)).containsExactly(VIEW.permissionCode());
        }
    }

    @Test
    void noGrantMeansNoAccess() {
        var revoked = new AccessScope(List.of());
        assertThat(revoked.allows(EDIT, EAST)).isFalse();
        assertThat(revoked.permissionsAt(EAST)).isEmpty();
    }
}
