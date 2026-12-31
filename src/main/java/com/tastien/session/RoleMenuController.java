package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.web.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
class RoleMenuController {
    private final SessionService sessions;
    private final RoleMenus menus;
    private final PlatformMenus platformMenus;
    private final RoleController roles;
    private final DSLContext db;

    RoleMenuController(
            SessionService sessions,
            RoleMenus menus,
            PlatformMenus platformMenus,
            RoleController roles,
            DSLContext db) {
        this.sessions = sessions;
        this.menus = menus;
        this.platformMenus = platformMenus;
        this.roles = roles;
        this.db = db;
    }

    record Operations(
            String code,
            String name,
            String resourceType,
            List<String> componentKeys,
            List<String> scopes,
            boolean highRisk) {}

    record RoleMenuWorkspace(
            RoleMenus.Configuration menu,
            RoleController.RoleDetails role,
            List<PlatformMenus.Component> components,
            List<Operations> operations,
            boolean canEditMenu,
            boolean canEditPermissions) {}

    record PatchRoleMenus(
            @Positive long version,
            @NotNull @Size(max = 300) List<PlatformMenus.Node> upserts,
            @NotNull @Size(max = 300) List<UUID> removedIds) {}

    record MenuRevision(long version) {}

    @GetMapping("/menu-components")
    ApiResponse<List<PlatformMenus.Component>> menuComponents() {
        sessions.management("platform:menu:view", false);
        return ok(platformMenus.components());
    }

    @GetMapping("/roles/{id}/menu-workspace")
    ApiResponse<RoleMenuWorkspace> getRoleMenuWorkspace(@PathVariable UUID id) {
        var actor = sessions.management("iam:role:view", false);
        var role = roles.readRole(id);
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:role:view",
                                role.orgId()),
                ACCESS_DENIED);
        return ok(workspace(actor, role));
    }

    @PatchMapping("/roles/{id}/menus")
    ApiResponse<MenuRevision> patchRoleMenus(
            @PathVariable UUID id, @Valid @RequestBody PatchRoleMenus body) {
        var actor = sessions.management("platform:menu:edit", true);
        require(headquarters(actor), ACCESS_DENIED);
        roles.readRole(id);
        return ok(
                new MenuRevision(
                        menus.patch(actor, id, body.version(), body.upserts(), body.removedIds())));
    }

    private RoleMenuWorkspace workspace(SessionIdentity actor, RoleController.Role role) {
        return new RoleMenuWorkspace(
                menus.read(role.id()),
                roles.details(role),
                platformMenus.components(),
                operations(),
                headquarters(actor),
                role.code().equals("PLATFORM_OPERATOR")
                        ? headquarters(actor)
                        : !role.kind().equals("system")
                                && actor.permissions().contains("iam:role:edit")
                                && sessions.resources()
                                        .allows(
                                                actor.accountId(),
                                                actor.identityId(),
                                                actor.roleId(),
                                                "iam:role:edit",
                                                role.orgId())
                                && !roles.roleIdsForMembership(actor.identityId())
                                        .contains(role.id()));
    }

    private boolean headquarters(SessionIdentity actor) {
        return RoleController.superAdmin(actor)
                && actor.permissions().contains("platform:menu:edit")
                && sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "platform:menu:edit",
                                null);
    }

    private static final Map<String, List<String>> PAGE_RESOURCES =
            Map.of(
                    "stores", List.of("profile"),
                    "organizations",
                            List.of(
                                    "account",
                                    "organization",
                                    "employee",
                                    "position",
                                    "membership"),
                    "menus", List.of("menu", "role", "permission"),
                    "dictionaries", List.of("dictionary"),
                    "logs", List.of("audit"));

    private List<Operations> operations() {
        return db.fetch(
                        """
                              select code,name,resource_type,risk from iam.permission
                              where enabled and category='operation' and code<>'session:context:view'
                              order by resource_type,code
                        """)
                .map(row -> {
                    var code = row.get("code", String.class);
                    var resource = row.get("resource_type", String.class);
                    var registeredName = row.get("name", String.class);
                    var name =
                            switch (code) {
                                case "iam:organization:view" -> "查看组织";
                                case "iam:employee:view" -> "查看成员";
                                case "iam:account:audit" -> "查看账号日志";
                                case "iam:account:close" -> "注销账号";
                                case "iam:account:create" -> "创建账号";
                                case "iam:account:disable" -> "停用与启用账号";
                                case "iam:account:edit" -> "编辑账号";
                                case "iam:account:password" -> "设置临时密码";
                                case "iam:account:recover" -> "处理账号找回";
                                case "iam:account:revoke" -> "撤销账号会话";
                                case "platform:audit:global" -> "查看全平台日志";
                                case "iam:membership:assign" -> "分配任职角色";
                                case "iam:membership:edit" -> "维护任职";
                                case "platform:menu:edit" -> "维护角色菜单";
                                case "iam:position:edit" -> "维护职位";
                                case "iam:role:edit" -> "维护角色";
                                case "iam:account:view" -> "查看账号";
                                case "iam:position:view" -> "查看岗位";
                                case "iam:membership:view" -> "查看任职";
                                case "iam:role:view" -> "查看角色";
                                case "iam:permission:view" -> "查看权限目录";
                                case "platform:menu:view" -> "查看菜单配置";
                                case "platform:dictionary:view" -> "查看字典";
                                case "platform:audit:view" -> "查看操作日志";
                                case "store:profile:view" -> "查看门店资料";
                                case "store:profile:edit" -> "编辑门店资料";
                                case "platform:dictionary:edit" -> "维护字典";
                                case "iam:organization:edit" -> "维护组织";
                                case "iam:employee:edit" -> "维护人员";
                                case "iam:role:grant" -> "授予角色权限";
                                default -> registeredName;
                            };
                    var keys =
                            PAGE_RESOURCES.entrySet().stream()
                                    .filter(entry -> entry.getValue().contains(resource))
                                    .map(Map.Entry::getKey)
                                    .sorted()
                                    .toList();
                    boolean highRisk = RoleController.highRisk(code, row.get("risk", String.class));
                    var scopes =
                            highRisk
                                    ? List.of("all")
                                    : resource.equals("profile")
                                            ? List.of(
                                                    "current",
                                                    "managed_stores",
                                                    "owned_stores",
                                                    "food_stores",
                                                    "supplied_stores",
                                                    "selected",
                                                    "all")
                                            : List.of("current", "subtree", "selected", "all");
                    return new Operations(code, name, resource, keys, scopes, highRisk);
                });
    }
}
