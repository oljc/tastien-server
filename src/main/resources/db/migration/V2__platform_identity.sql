CREATE TABLE iam.employee (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    employee_no text NOT NULL UNIQUE CHECK (btrim(employee_no) <> ''),
    name text NOT NULL CHECK (btrim(name) <> ''),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','left')),
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE iam.account ADD CONSTRAINT account_employee FOREIGN KEY (employee_id) REFERENCES iam.employee;
CREATE UNIQUE INDEX account_employee_open ON iam.account(employee_id)
    WHERE employee_id IS NOT NULL AND status <> 'closed';

ALTER TABLE iam.organization ADD COLUMN code text DEFAULT ('ORG_' || replace(uuidv7()::text, '-', ''));
UPDATE iam.organization SET code = 'ORG_' || replace(id::text, '-', '');
ALTER TABLE iam.organization
    ALTER COLUMN code SET NOT NULL,
    ADD CONSTRAINT organization_code UNIQUE (code),
    ADD COLUMN parent_id uuid REFERENCES iam.organization,
    ADD CONSTRAINT organization_not_self CHECK (id <> parent_id),
    ADD COLUMN version bigint NOT NULL DEFAULT 1,
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX organization_parent ON iam.organization(parent_id);

CREATE TABLE iam.organization_relation (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    type text NOT NULL CHECK (type IN ('operates','manages','food_safety','supplies')),
    source_id uuid NOT NULL REFERENCES iam.organization,
    target_id uuid NOT NULL REFERENCES iam.organization,
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    version bigint NOT NULL DEFAULT 1,
    CHECK (source_id <> target_id),
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);
CREATE INDEX organization_relation_source ON iam.organization_relation(type, source_id, valid_from);
CREATE INDEX organization_relation_target ON iam.organization_relation(type, target_id, valid_from);
CREATE UNIQUE INDEX organization_relation_open ON iam.organization_relation(type, source_id, target_id)
    WHERE valid_until IS NULL;
CREATE UNIQUE INDEX organization_relation_primary ON iam.organization_relation(type, target_id)
    WHERE valid_until IS NULL AND type IN ('operates','manages');

CREATE TABLE iam.position (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL REFERENCES iam.organization,
    code text NOT NULL CHECK (btrim(code) <> ''),
    name text NOT NULL CHECK (btrim(name) <> ''),
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    UNIQUE (organization_id, code)
);

ALTER TABLE iam.membership ADD COLUMN version bigint NOT NULL DEFAULT 1,
    ADD COLUMN revoked_at timestamptz;
CREATE INDEX membership_organization ON iam.membership(organization_id, valid_from)
    WHERE revoked_at IS NULL;

CREATE TABLE iam.membership_position (
    membership_id uuid NOT NULL REFERENCES iam.membership(id),
    position_id uuid NOT NULL REFERENCES iam.position,
    PRIMARY KEY (membership_id, position_id)
);
ALTER TABLE iam.membership_role ADD COLUMN assigned_by uuid REFERENCES iam.account,
    ADD COLUMN assigned_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX membership_role_role ON iam.membership_role(role_id, organization_id, account_id);

ALTER TABLE iam.role ADD COLUMN kind text NOT NULL DEFAULT 'business'
    CHECK (kind IN ('system','business','custom')),
    ADD COLUMN owner_organization_id uuid REFERENCES iam.organization,
    ADD COLUMN description text,
    ADD COLUMN delegable boolean NOT NULL DEFAULT false,
    ADD COLUMN version bigint NOT NULL DEFAULT 1,
    ADD CONSTRAINT role_custom_owner CHECK (kind <> 'custom' OR owner_organization_id IS NOT NULL);
UPDATE iam.role SET kind='system' WHERE code IN ('IAM_ADMIN','IAM_MEMBER');

ALTER TABLE iam.permission ADD COLUMN name text,
    ADD COLUMN category text NOT NULL DEFAULT 'operation' CHECK (category IN ('page','operation')),
    ADD COLUMN enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN risk text NOT NULL DEFAULT 'normal' CHECK (risk IN ('normal','high'));
UPDATE iam.permission SET name=code;
ALTER TABLE iam.permission ALTER COLUMN name SET NOT NULL;

ALTER TABLE iam.role_permission ADD COLUMN scope text NOT NULL DEFAULT 'current'
    CHECK (scope IN ('self','current','subtree','managed_stores','owned_stores','food_stores',
                     'supplied_stores','selected','all'));
UPDATE iam.role_permission SET scope='all'
WHERE permission_code LIKE 'iam:account:%'
  AND role_id IN (SELECT id FROM iam.role WHERE code='IAM_ADMIN');

CREATE TABLE iam.role_permission_org (
    role_id uuid NOT NULL,
    permission_code text NOT NULL,
    organization_id uuid NOT NULL REFERENCES iam.organization,
    PRIMARY KEY (role_id, permission_code, organization_id),
    FOREIGN KEY (role_id, permission_code) REFERENCES iam.role_permission ON DELETE CASCADE
);

CREATE TABLE iam.authz_revision (
    id smallint PRIMARY KEY CHECK (id = 1),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
INSERT INTO iam.authz_revision(id) VALUES (1);

INSERT INTO iam.permission(code, resource_type, name)
SELECT code, split_part(code, ':', 2), code
FROM unnest(ARRAY[
    'iam:organization:view','iam:organization:edit','iam:employee:view','iam:employee:edit',
    'iam:position:view','iam:position:edit','iam:membership:view','iam:membership:edit',
    'iam:membership:assign','iam:role:view','iam:role:edit','iam:role:grant','iam:permission:view',
    'platform:menu:view','platform:menu:edit','platform:menu:publish',
    'platform:dictionary:view','platform:dictionary:edit','platform:audit:view','platform:audit:global',
    'store:profile:view','store:profile:edit'
]) AS catalog(code);

INSERT INTO iam.role(code, name, kind) VALUES ('PLATFORM_ADMIN', '平台配置管理员', 'system');
INSERT INTO iam.role_permission(role_id, permission_code, scope)
SELECT r.id, p.code, CASE WHEN p.code='session:context:view' THEN 'current' ELSE 'all' END
FROM iam.role r CROSS JOIN iam.permission p
WHERE r.code='PLATFORM_ADMIN' AND (p.code='session:context:view' OR p.code LIKE 'platform:%'
    OR (p.code LIKE 'iam:%' AND p.code NOT LIKE 'iam:account:%') OR p.code LIKE 'store:profile:%');
