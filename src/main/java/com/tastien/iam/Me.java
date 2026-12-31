package com.tastien.iam;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/** Snapshot for rendering the current session. Never accepted as an authorization input. */
public record Me(
        User user,
        List<Organization> organizations,
        Organization currentOrganization,
        List<Role> roles,
        List<@Pattern(regexp = "^[^*]+$") String> permissions,
        List<Menu> menus,
        @Min(0) @Max(9007199254740991L) long authorizationVersion) {

    public Me {
        organizations = List.copyOf(organizations);
        roles = List.copyOf(roles);
        permissions = List.copyOf(permissions);
        menus = List.copyOf(menus);
    }

    public record User(
            UUID id,
            String username,
            String nickname,
            @Nullable String avatar,
            @Nullable UUID employeeId) {}

    public record Organization(UUID id, String name, String type, UUID identityId) {}

    public record Role(UUID id, String code, String name) {}

    public record Menu(
            UUID id,
            String name,
            @Nullable String path,
            @Nullable String component,
            @Nullable String icon,
            int sort,
            boolean visible,
            List<Menu> children,
            @Nullable String routeName) {
        public Menu {
            children = List.copyOf(children);
        }
    }
}
