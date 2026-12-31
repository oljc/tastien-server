package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;

import com.tastien.iam.ResourceAuthorization;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.stereotype.Service;

@Service
record RoleMenus(DSLContext db, ResourceAuthorization authorization, OperationLog logs) {
    record Configuration(UUID roleId, long version, List<PlatformMenus.Node> nodes) {}

    Configuration read(UUID roleId) {
        var version =
                db.fetchOptional(
                                "select version from platform.role_menu_configuration where role_id=?",
                                roleId)
                        .map(row -> row.get(0, Long.class))
                        .orElse(1L);
        var nodes =
                db.fetch(
                                """
                                select id,parent_id,kind,name,icon,sort_order,visible,enabled,
                                       route_name,path,component_key
                                from platform.role_menu_node
                                where role_id=? order by sort_order,id
                                """,
                                roleId)
                        .into(PlatformMenus.Node.class);
        return new Configuration(roleId, version, nodes);
    }

    long patch(
            SessionIdentity actor,
            UUID roleId,
            long version,
            List<PlatformMenus.Node> upserts,
            List<UUID> removedIds) {
        var before = read(roleId);
        require(before.version() == version, RESOURCE_CONFLICT);
        var next = new LinkedHashMap<UUID, PlatformMenus.Node>();
        before.nodes().forEach(node -> next.put(node.id(), node));
        var touched = new HashSet<UUID>();
        var deletes = new ArrayList<UUID>();
        for (var id : removedIds) {
            require(touched.add(id) && next.remove(id) != null, VALIDATION_FAILED);
            deletes.add(id);
        }
        var changes = new ArrayList<PlatformMenus.Node>();
        for (var node : upserts) {
            require(node != null && touched.add(node.id()), VALIDATION_FAILED);
            var old = next.put(node.id(), node);
            if (node.equals(old)) continue;
            // Free unique keys before a multi-node path or route-name exchange.
            if (old != null
                    && upserts.size() > 1
                    && (!Objects.equals(old.path(), node.path())
                            || !Objects.equals(old.routeName(), node.routeName())))
                deletes.add(node.id());
            changes.add(node);
        }
        PlatformMenus.validate(new ArrayList<>(next.values()));
        if (changes.isEmpty() && deletes.isEmpty()) return version;
        db.execute(
                "insert into platform.role_menu_configuration(role_id) values(?) on conflict do nothing",
                roleId);
        require(
                db.execute(
                                "update platform.role_menu_configuration set version=version+1 where role_id=? and version=?",
                                roleId,
                                version)
                        == 1,
                RESOURCE_CONFLICT);
        if (!deletes.isEmpty())
            db.execute(
                    "delete from platform.role_menu_node where role_id=? and id=any(?::uuid[])",
                    roleId,
                    deletes.toArray(UUID[]::new));
        if (!changes.isEmpty()) {
            var batch =
                    db.batch(
                            db.query(
                                    """
                                    insert into platform.role_menu_node(role_id,id,parent_id,kind,name,icon,sort_order,
                                        visible,enabled,route_name,path,component_key) values(?,?,?,?,?,?,?,?,?,?,?,?)
                                    on conflict (role_id,id) do update set parent_id=excluded.parent_id,
                                        kind=excluded.kind,name=excluded.name,icon=excluded.icon,sort_order=excluded.sort_order,
                                        visible=excluded.visible,enabled=excluded.enabled,route_name=excluded.route_name,
                                        path=excluded.path,component_key=excluded.component_key
                                    """,
                                    new Object[12]));
            for (var node : changes)
                batch.bind(
                        roleId,
                        node.id(),
                        node.parentId(),
                        node.kind(),
                        node.name(),
                        node.icon(),
                        node.sortOrder(),
                        node.visible(),
                        node.enabled(),
                        node.routeName(),
                        node.path(),
                        node.componentKey());
            batch.execute();
        }
        protectAdministration();
        authorization.changed();
        logs.write(
                actor,
                "role.menu",
                "role",
                roleId,
                actor.me().currentOrganization().id(),
                null,
                Map.of(
                        "nodes",
                        before.nodes().stream().filter(n -> touched.contains(n.id())).toList()),
                Map.of("nodes", upserts));
        return version + 1;
    }

    private void protectAdministration() {
        require(
                db.fetchSingle(
                                """
                                with recursive visible_nodes as (
                                    select role_id,id,component_key from platform.role_menu_node
                                     where parent_id is null and visible and enabled
                                    union all
                                    select n.role_id,n.id,n.component_key from visible_nodes p
                                      join platform.role_menu_node n on n.role_id=p.role_id and n.parent_id=p.id
                                     where n.visible and n.enabled
                                )
                                select exists (
                                    select 1 from visible_nodes n
                                    join iam.role r on r.id=n.role_id and r.enabled and r.code='SUPER_ADMIN'
                                    join iam.membership_role mr on mr.role_id=r.id
                                    join iam.membership m on m.account_id=mr.account_id and m.organization_id=mr.organization_id
                                    join iam.organization o on o.id=m.organization_id and o.enabled and o.type='HQ'
                                    join iam.account a on a.id=m.account_id and a.enabled and a.status='active' and not a.mfa_required
                                    where n.component_key='menus' and m.revoked_at is null and m.valid_until is null
                                      and m.valid_from<=clock_timestamp()
                                      and exists (select 1 from iam.role_permission rp join iam.permission p on p.code=rp.permission_code
                                          where rp.role_id=r.id and rp.permission_code='platform:menu:edit'
                                            and p.enabled and not rp.denied and rp.scope='all')
                                )
                                """)
                        .get(0, boolean.class),
                RESOURCE_CONFLICT);
    }
}
