package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
class RoleController {
    private final SessionService sessions;
    private final DirectoryController directory;
    private final DSLContext db;
    private final OperationLog log;

    RoleController(
            SessionService sessions,
            DirectoryController directory,
            DSLContext db,
            OperationLog log) {
        this.sessions = sessions;
        this.directory = directory;
        this.db = db;
        this.log = log;
    }

    private static final Set<String> SCOPES =
            Set.of(
                    "self",
                    "current",
                    "subtree",
                    "managed_stores",
                    "owned_stores",
                    "food_stores",
                    "supplied_stores",
                    "selected",
                    "all");

    record Role(
            UUID id,
            String code,
            String name,
            String kind,
            UUID orgId,
            String description,
            boolean enabled,
            boolean delegable,
            long version) {}

    record Permission(
            String code,
            String resourceType,
            String name,
            String category,
            String risk,
            boolean enabled) {}

    record Rule(
            @NotBlank String permissionCode,
            boolean denied,
            @NotBlank String scope,
            @NotNull List<UUID> orgIds) {}

    record RoleDetails(Role role, List<Rule> permissions) {}

    record RoleCreateRequest(
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Z][A-Z0-9_]*") String code,
            @NotBlank @Size(max = 100) String name,
            @Size(max = 300) String description,
            @NotNull UUID orgId,
            boolean delegable) {}

    record RoleEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 100) String name,
            @Size(max = 300) String description,
            @NotNull Boolean enabled,
            boolean delegable) {}

    record RoleRulesRequest(
            @Positive long version,
            @NotNull @Size(max = 150) List<@NotNull @Valid Rule> permissions,
            @NotNull Boolean confirmed) {}

    record MembershipRoles(
            List<UUID> roleIds,
            long version,
            @org.jspecify.annotations.Nullable UUID defaultRoleId) {}

    private MembershipRoles membershipRoles(UUID id, List<UUID> roleIds, long version) {
        UUID preferred =
                db.fetchSingle("select default_role_id from iam.membership where id=?", id)
                        .get(0, UUID.class);
        return new MembershipRoles(
                roleIds,
                version,
                preferred != null && roleIds.contains(preferred) ? preferred : null);
    }

    private static final String ROLE =
            "select id,code,name,kind,owner_organization_id,description,enabled,delegable,version from iam.role";

    @GetMapping("/roles")
    ApiResponse<List<Role>> roles() {
        var actor = sessions.management("iam:role:view", false);
        var owner = field(name("owner_organization_id"), UUID.class);
        var filter =
                sessions.resources()
                        .scope(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:role:view",
                                owner);
        return ok(
                db.fetch(
                                ROLE
                                        + " where {0} order by case code when 'SUPER_ADMIN' then 0 when 'PLATFORM_OPERATOR' then 1 else 2 end,name,id",
                                filter)
                        .into(Role.class));
    }

    @GetMapping("/roles/{id}")
    ApiResponse<RoleDetails> role(@PathVariable UUID id) {
        var actor = sessions.management("iam:role:view", false);
        var role = readRole(id);
        authorize(actor, "iam:role:view", role.orgId());
        return ok(details(role));
    }

    @GetMapping("/permissions")
    ApiResponse<List<Permission>> permissions() {
        sessions.management("iam:permission:view", false);
        return ok(
                db.fetch(
                                """
                                select code,resource_type,name,category,risk,enabled from iam.permission order by resource_type,code
                                """)
                        .into(Permission.class));
    }

    @PostMapping("/roles")
    ApiResponse<RoleDetails> createRole(@Valid @RequestBody RoleCreateRequest body) {
        var actor = sessions.management("iam:role:edit", true);
        return ok(details(newRole(actor, body)));
    }

    @PatchMapping("/roles/{id}")
    ApiResponse<RoleDetails> editRole(
            @PathVariable UUID id, @Valid @RequestBody RoleEditRequest body) {
        var actor = sessions.management("iam:role:edit", true);
        var role = editable(actor, id, body.version());
        db.execute(
                """
                update iam.role set name=?,description=?,enabled=?,delegable=?,version=version+1 where id=?
                """,
                body.name(),
                body.description(),
                body.enabled(),
                body.delegable(),
                id);
        sessions.resources().changed();
        log.write(
                actor,
                "role.edit",
                "role",
                id,
                role.orgId(),
                null,
                Map.of("enabled", role.enabled()),
                Map.of("enabled", body.enabled()));
        return ok(details(readRole(id)));
    }

    @PostMapping("/roles/{id}/copy")
    ApiResponse<RoleDetails> copyRole(
            @PathVariable UUID id,
            @Valid @RequestBody RoleCreateRequest body,
            @RequestParam(defaultValue = "false") boolean confirmed) {
        var actor = sessions.management("iam:role:edit", true);
        var source = readRole(id);
        require(!source.kind().equals("system"), ACCESS_DENIED);
        authorize(actor, "iam:role:view", source.orgId());
        var role = newRole(actor, body);
        replaceRules(actor, role, rules(source.id()), confirmed);
        return ok(details(readRole(role.id())));
    }

    @PutMapping("/roles/{id}/permissions")
    ApiResponse<RoleDetails> replaceRolePermissions(
            @PathVariable UUID id, @Valid @RequestBody RoleRulesRequest body) {
        var actor = sessions.management("iam:role:edit", true);
        var role = permissionTarget(actor, id, body.version());
        replaceRules(actor, role, body.permissions(), body.confirmed());
        return ok(details(readRole(id)));
    }

    @GetMapping("/memberships/{id}/roles")
    ApiResponse<MembershipRoles> membershipRoles(@PathVariable UUID id) {
        var actor = sessions.management("iam:membership:view", false);
        var member = directory.member(id);
        authorize(actor, "iam:membership:view", member.orgId());
        return ok(membershipRoles(id, roleIds(member), member.version()));
    }

    @PutMapping("/memberships/{id}/roles")
    ApiResponse<MembershipRoles> replaceMembershipRoles(
            @PathVariable UUID id,
            @Valid @RequestBody DirectoryController.MembershipRolesRequest body) {
        var actor = sessions.management("iam:membership:assign", true);
        require(body.confirmed(), VALIDATION_FAILED);
        return ok(assign(actor, id, body.version(), body.roleIds()));
    }

    @DeleteMapping("/roles/{id}")
    ApiResponse<Boolean> deleteRole(@PathVariable UUID id, @RequestParam long version) {
        var actor = sessions.management("iam:role:edit", true);
        var role = editable(actor, id, version);
        require(
                !db.fetchSingle(
                                """
                                select exists(select 1 from iam.membership_role where role_id=?)
                                """,
                                id)
                        .get(0, boolean.class),
                RESOURCE_CONFLICT);
        db.execute("delete from iam.role_permission where role_id=?", id);
        require(
                db.execute("delete from iam.role where id=? and version=?", id, version) == 1,
                RESOURCE_CONFLICT);
        sessions.resources().changed();
        log.write(
                actor,
                "role.delete",
                "role",
                id,
                role.orgId(),
                null,
                Map.of("name", role.name()),
                Map.of());
        return ok(true);
    }

    record DefaultRoleRequest(@Positive long version, @NotNull UUID roleId) {}

    @PutMapping("/memberships/{id}/default-role")
    ApiResponse<MembershipRoles> setDefaultRole(
            @PathVariable UUID id, @Valid @RequestBody DefaultRoleRequest body) {
        var actor = sessions.management("iam:membership:assign", true);
        var member = directory.member(id);
        authorize(actor, "iam:membership:assign", member.orgId());
        require(
                member.version() == body.version() && member.revokedAt() == null,
                RESOURCE_CONFLICT);
        require(
                roleIds(member).contains(body.roleId()) && readRole(body.roleId()).enabled(),
                VALIDATION_FAILED);
        var previous =
                db.fetchSingle("select default_role_id from iam.membership where id=?", id)
                        .get(0, UUID.class);
        require(
                db.execute(
                                "update iam.membership set default_role_id=?,version=version+1 where id=? and version=?",
                                body.roleId(),
                                id,
                                body.version())
                        == 1,
                RESOURCE_CONFLICT);
        sessions.resources().changed();
        log.write(
                actor,
                "membership.default-role",
                "membership",
                id,
                member.orgId(),
                null,
                previous == null ? Map.of() : Map.of("roleId", previous),
                Map.of("roleId", body.roleId()));
        return ok(membershipRoles(id, roleIds(member), body.version() + 1));
    }

    private MembershipRoles assign(
            SessionIdentity actor, UUID id, long version, List<UUID> roleIds) {
        var member = directory.member(id);
        authorize(actor, "iam:membership:assign", member.orgId());
        require(member.version() == version && member.revokedAt() == null, RESOURCE_CONFLICT);
        require(!member.accountId().equals(actor.accountId()), ACCESS_DENIED);
        require(
                roleIds.stream().noneMatch(Objects::isNull)
                        && new HashSet<>(roleIds).size() == roleIds.size(),
                VALIDATION_FAILED);
        var previous = roleIds(member);
        for (var roleId : roleIds) {
            var role = readRole(roleId);
            if (previous.contains(roleId)) continue;
            require(role.enabled(), VALIDATION_FAILED);
            if (role.kind().equals("system")) {
                require(
                        superAdmin(actor) && directory.org(member.orgId()).type().equals("HQ"),
                        ACCESS_DENIED);
                authorize(actor, "iam:role:grant", null);
            } else {
                authorize(actor, "iam:role:grant", member.orgId());
                require(
                        role.delegable()
                                && role.orgId() != null
                                && inTree(role.orgId(), member.orgId()),
                        ACCESS_DENIED);
                checkRules(actor, member.orgId(), rules(roleId));
            }
        }
        for (var old : previous) {
            if (roleIds.contains(old)) continue;
            var role = readRole(old);
            if (role.kind().equals("system")) {
                require(superAdmin(actor), ACCESS_DENIED);
                authorize(actor, "iam:role:grant", null);
                if (role.code().equals("SUPER_ADMIN"))
                    sessions.protectLastAdministrator(member.accountId());
            } else {
                authorize(actor, "iam:role:grant", member.orgId());
            }
            db.execute(
                    "delete from iam.membership_role where account_id=? and organization_id=? and role_id=?",
                    member.accountId(),
                    member.orgId(),
                    old);
        }
        for (var role : roleIds) {
            db.execute(
                    """
                    insert into iam.membership_role(account_id,organization_id,role_id,assigned_by)
                    values(?,?,?,?) on conflict do nothing
                    """,
                    member.accountId(),
                    member.orgId(),
                    role,
                    actor.accountId());
        }
        db.execute("update iam.membership set version=version+1 where id=?", id);
        sessions.resources().changed();
        log.write(
                actor,
                "membership.roles",
                "membership",
                id,
                member.orgId(),
                null,
                Map.of("roleIds", previous),
                Map.of("roleIds", roleIds));
        return membershipRoles(id, roleIds, version + 1);
    }

    private boolean inTree(UUID owner, UUID target) {
        return db.fetchSingle(
                        """
                        with recursive parents(id,parent_id) as (select id,parent_id from iam.organization where id=?
                            union select o.id,o.parent_id from iam.organization o join parents p on o.id=p.parent_id)
                        select exists(select from parents where id=?)
                        """,
                        target,
                        owner)
                .get(0, boolean.class);
    }

    private List<UUID> roleIds(DirectoryController.Membership member) {
        return db.fetch(
                        "select role_id from iam.membership_role where account_id=? and organization_id=? order by role_id",
                        member.accountId(),
                        member.orgId())
                .getValues(0, UUID.class);
    }

    private Role newRole(SessionIdentity actor, RoleCreateRequest body) {
        authorize(actor, "iam:role:edit", body.orgId());
        require(directory.org(body.orgId()).enabled(), VALIDATION_FAILED);
        UUID id =
                db.fetchOptional(
                                """
                                insert into iam.role(code,name,kind,owner_organization_id,description,delegable)
                                values(?,?,'custom',?,?,?) on conflict do nothing returning id
                                """,
                                body.code(),
                                body.name(),
                                body.orgId(),
                                body.description(),
                                body.delegable())
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT))
                        .get(0, UUID.class);
        db.execute(
                "insert into iam.role_permission(role_id,permission_code,scope) values(?,'session:context:view','current')",
                id);
        sessions.resources().changed();
        log.write(
                actor,
                "role.create",
                "role",
                id,
                body.orgId(),
                null,
                null,
                Map.of("code", body.code()));
        return readRole(id);
    }

    static boolean superAdmin(SessionIdentity actor) {
        return "HQ".equals(actor.me().currentOrganization().type())
                && actor.me().roles().stream()
                        .anyMatch(role ->
                                role.id().equals(actor.roleId())
                                        && role.code().equals("SUPER_ADMIN"));
    }

    private Role permissionTarget(SessionIdentity actor, UUID id, long version) {
        var role = readRole(id);
        if (!role.code().equals("PLATFORM_OPERATOR")) return editable(actor, id, version);
        require(superAdmin(actor), ACCESS_DENIED);
        require(role.version() == version, RESOURCE_CONFLICT);
        return role;
    }

    private Role editable(SessionIdentity actor, UUID id, long version) {
        var role = readRole(id);
        require(!role.kind().equals("system"), ACCESS_DENIED);
        authorize(actor, "iam:role:edit", role.orgId());
        require(!roleIds(directory.member(actor.identityId())).contains(id), ACCESS_DENIED);
        require(role.version() == version, RESOURCE_CONFLICT);
        return role;
    }

    Role readRole(UUID id) {
        return db.fetchOptional(ROLE + " where id=?", id)
                .map(row -> row.into(Role.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }

    RoleDetails details(Role role) {
        return new RoleDetails(role, rules(role.id()));
    }

    private List<Rule> rules(UUID role) {
        return db.fetch(
                        "select permission_code,denied,scope from iam.role_permission where role_id=? order by permission_code",
                        role)
                .map(row ->
                        new Rule(
                                row.get("permission_code", String.class),
                                row.get("denied", boolean.class),
                                row.get("scope", String.class),
                                db.fetch(
                                                """
                                                select organization_id from iam.role_permission_org where role_id=? and permission_code=?
                                                order by organization_id
                                                """,
                                                role,
                                                row.get("permission_code"))
                                        .getValues(0, UUID.class)));
    }

    List<UUID> roleIdsForMembership(UUID membershipId) {
        return roleIds(directory.member(membershipId));
    }

    static boolean highRisk(String code, String risk) {
        return code.startsWith("platform:")
                || code.startsWith("iam:account:")
                || "high".equals(risk);
    }

    private void replaceRules(
            SessionIdentity actor, Role role, List<Rule> rules, boolean confirmed) {
        authorize(actor, "iam:role:grant", role.orgId());
        var previous = rules(role.id());
        var changed = new HashSet<>(previous);
        changed.removeAll(rules);
        for (var rule : rules) if (!previous.contains(rule)) changed.add(rule);
        var risk =
                db.fetch("select code,risk from iam.permission where enabled")
                        .intoMap(row -> row.get(0, String.class), row -> row.get(1, String.class));
        for (var rule : changed) {
            if (rule.permissionCode().equals("session:context:view")) continue;
            if (highRisk(rule.permissionCode(), risk.get(rule.permissionCode()))
                    || "all".equals(rule.scope())) require(confirmed, VALIDATION_FAILED);
        }
        checkRules(actor, role.orgId(), rules);
        var removed = previous.stream().filter(rule -> !rules.contains(rule)).toList();
        checkRules(actor, role.orgId(), removed);
        for (var organization :
                db.fetch(
                                "select distinct organization_id from iam.membership_role where role_id=?",
                                role.id())
                        .getValues(0, UUID.class)) {
            authorize(actor, "iam:role:grant", organization);
            checkRules(actor, organization, rules);
            checkRules(actor, organization, removed);
        }
        persistRules(actor, role, rules);
    }

    private void persistRules(SessionIdentity actor, Role role, List<Rule> rules) {
        var previous = rules(role.id());
        if (role.code().equals("PLATFORM_OPERATOR")) {
            require(superAdmin(actor), ACCESS_DENIED);
        }
        rules = new ArrayList<>(rules);
        rules.removeIf(rule -> rule.permissionCode().equals("session:context:view"));
        rules.add(new Rule("session:context:view", false, "current", List.of()));
        db.execute("delete from iam.role_permission where role_id=?", role.id());
        for (var rule : rules) {
            db.execute(
                    "insert into iam.role_permission(role_id,permission_code,denied,scope) values(?,?,?,?)",
                    role.id(),
                    rule.permissionCode(),
                    rule.denied(),
                    rule.scope());
            for (var org : rule.orgIds()) {
                db.execute(
                        "insert into iam.role_permission_org(role_id,permission_code,organization_id) values(?,?,?)",
                        role.id(),
                        rule.permissionCode(),
                        org);
            }
        }
        db.execute("update iam.role set version=version+1 where id=?", role.id());
        sessions.resources().changed();
        log.write(
                actor,
                "role.permissions",
                "role",
                role.id(),
                role.orgId(),
                null,
                Map.of("permissions", previous),
                Map.of("permissions", rules));
    }

    private void checkRules(SessionIdentity actor, UUID anchor, List<Rule> rules) {
        var codes = new HashSet<String>();
        for (var rule : rules) {
            require(
                    rule != null
                            && rule.permissionCode() != null
                            && codes.add(rule.permissionCode())
                            && SCOPES.contains(rule.scope())
                            && rule.orgIds() != null
                            && !rule.orgIds().contains(null)
                            && new HashSet<>(rule.orgIds()).size() == rule.orgIds().size(),
                    VALIDATION_FAILED);
            require(rule.scope().equals("selected") == !rule.orgIds().isEmpty(), VALIDATION_FAILED);
            require(
                    db.fetchSingle(
                                    "select exists(select from iam.permission where code=? and enabled)",
                                    rule.permissionCode())
                            .get(0, boolean.class),
                    VALIDATION_FAILED);
            if (rule.permissionCode().equals("session:context:view")) {
                require(!rule.denied() && rule.scope().equals("current"), VALIDATION_FAILED);
                continue;
            }
            if (rule.permissionCode().startsWith("iam:account:")
                    || rule.permissionCode().startsWith("platform:"))
                require(rule.scope().equals("all"), ACCESS_DENIED);
            switch (rule.scope()) {
                case "all" -> {
                    authorize(actor, rule.permissionCode(), null);
                }
                case "current", "self" -> authorize(actor, rule.permissionCode(), anchor);
                case "selected" -> {
                    for (var org : rule.orgIds()) authorize(actor, rule.permissionCode(), org);
                }
                default -> authorize(actor, rule.permissionCode(), null);
            }
        }
    }

    private void authorize(SessionIdentity actor, String permission, UUID org) {
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                permission,
                                org),
                ACCESS_DENIED);
    }
}
