-- Seed the first management entry in its own role tree on an empty installation.
insert into platform.role_menu_configuration(role_id)
select id from iam.role where code='PLATFORM_ADMIN'
on conflict do nothing;

insert into platform.role_menu_node (
    role_id, id, kind, name, icon, sort_order, visible, enabled,
    route_name, path, component_key
)
select r.id, '451ea926-6814-4602-8ba6-9971730eb51e'::uuid,
       'page', '角色与菜单', 'MenuOutlined', 10, true, true,
       'role-menu-workspace', '/system/menus', 'menus'
from iam.role r
where r.code='PLATFORM_ADMIN'
  and not exists (select 1 from platform.role_menu_node n where n.role_id=r.id);

-- Existing revision records are retained as historical data.
update iam.permission set enabled=false where code='platform:menu:publish';

drop table platform.role_menu_rollout;
