-- Retire previous grants without transferring them to a more privileged role.
create temporary table retired_roles on commit drop as
select id from iam.role where kind='system' and code in ('IAM_ADMIN','IAM_MEMBER','PLATFORM_ADMIN');

delete from iam.membership_role where role_id in (select id from retired_roles);
delete from iam.role_permission where role_id in (select id from retired_roles);
update iam.access_request set applicant_role_id=null where applicant_role_id in (select id from retired_roles);
update iam.access_request set verified_role_id=null where verified_role_id in (select id from retired_roles);
delete from iam.role where id in (select id from retired_roles);

insert into iam.role(code,name,kind,description) values
('SUPER_ADMIN','超级管理员','system','管理平台成员、组织、角色和菜单。'),
('PLATFORM_OPERATOR','平台运营','system','由超级管理员配置菜单和操作权限。');

insert into iam.role_permission(role_id,permission_code,scope)
select r.id,p.code,case when p.code='session:context:view' then 'current' else 'all' end
from iam.role r cross join iam.permission p
where r.kind='system' and p.enabled
and (r.code='SUPER_ADMIN' or p.code='session:context:view');

insert into platform.role_menu_configuration(role_id)
select id from iam.role where kind='system';

insert into platform.role_menu_node(role_id,id,kind,name,icon,sort_order,visible,enabled,route_name,path,component_key)
select r.id,uuidv7(),'page',m.name,m.icon,m.sort_order,true,true,m.route_name,m.path,m.component_key
from iam.role r cross join (values
 ('成员与组织','ApartmentOutlined',10,'organizations','/system/organizations','organizations'),
 ('角色与菜单','MenuOutlined',20,'role-menu-workspace','/system/menus','menus')
) as m(name,icon,sort_order,route_name,path,component_key)
where r.code='SUPER_ADMIN';

delete from platform.role_menu_node where component_key in ('accounts','roles');
drop table platform.menu_node, platform.menu_revision, platform.menu_item;
update iam.authz_revision set revision=revision+1 where id=1;
