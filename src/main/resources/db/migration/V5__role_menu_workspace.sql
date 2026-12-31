create table platform.role_menu_configuration (
    role_id uuid primary key references iam.role(id) on delete cascade,
    version bigint not null default 1 check (version > 0)
);

create table platform.role_menu_node (
    role_id uuid not null references platform.role_menu_configuration(role_id) on delete cascade,
    id uuid not null,
    parent_id uuid,
    kind text not null check (kind in ('group', 'page')),
    name varchar(64) not null,
    icon varchar(80),
    sort_order int not null,
    visible boolean not null,
    enabled boolean not null,
    route_name varchar(64),
    path varchar(240),
    component_key varchar(64),
    primary key (role_id, id),
    foreign key (role_id, parent_id) references platform.role_menu_node(role_id, id)
        deferrable initially deferred,
    unique (role_id, path),
    unique (role_id, route_name),
    check ((kind = 'page' and path is not null and component_key is not null and route_name is not null)
        or (kind = 'group' and path is null and component_key is null and route_name is null))
);
create index role_menu_node_order on platform.role_menu_node(role_id, parent_id, sort_order, id);

create table platform.role_menu_rollout (
    id integer primary key check (id = 1),
    enabled boolean not null default false
);
insert into platform.role_menu_rollout(id) values (1);

alter table iam.session add column current_role_id uuid references iam.role(id) on delete set null;
alter table iam.membership add column default_role_id uuid references iam.role(id) on delete set null;

create table iam.membership_last_role (
    membership_id uuid primary key references iam.membership(id) on delete cascade,
    role_id uuid not null references iam.role(id) on delete cascade
);

alter table iam.access_request
    add column applicant_role_id uuid references iam.role(id),
    add column verified_role_id uuid references iam.role(id);
