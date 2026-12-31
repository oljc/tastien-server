package com.tastien.iam.internal;

import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Only combine grants after matching both resource and operation. A denial always wins. */
final class AccessScope {
    record Operation(String resourceType, String permissionCode) {}

    record Grant(Operation operation, UUID organizationId, boolean denied) {}

    private final Map<Operation, Set<UUID>> allowed = new HashMap<>();

    AccessScope(Collection<Grant> grants) {
        for (var grant : grants) {
            if (!grant.denied()) {
                allowed.computeIfAbsent(grant.operation(), _ -> new HashSet<>())
                        .add(grant.organizationId());
            }
        }
        for (var grant : grants) {
            if (grant.denied()) {
                var organizations = allowed.get(grant.operation());
                if (organizations != null) {
                    organizations.remove(grant.organizationId());
                }
            }
        }
    }

    boolean allows(Operation operation, UUID organizationId) {
        return allowed.getOrDefault(operation, Set.of()).contains(organizationId);
    }

    List<String> permissionsAt(UUID organizationId) {
        return allowed.entrySet().stream()
                .filter(entry -> entry.getValue().contains(organizationId))
                .map(entry -> entry.getKey().permissionCode())
                .distinct()
                .sorted()
                .toList();
    }
}
