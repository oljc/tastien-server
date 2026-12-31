alter table iam.organization add column icon varchar(80);
alter table iam.position add column suggested_role_id uuid references iam.role(id) on delete set null;
create index position_suggested_role on iam.position(suggested_role_id) where suggested_role_id is not null;
