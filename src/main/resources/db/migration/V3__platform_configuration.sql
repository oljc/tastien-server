CREATE SCHEMA platform;

CREATE TABLE platform.menu_item (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE platform.menu_revision (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    base_revision_id uuid REFERENCES platform.menu_revision,
    status varchar(12) NOT NULL CHECK (status IN ('draft','published','archived')),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by uuid REFERENCES iam.account,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_by uuid REFERENCES iam.account,
    published_at timestamptz,
    change_note varchar(300)
);
CREATE UNIQUE INDEX menu_single_publication ON platform.menu_revision(status) WHERE status='published';
CREATE TABLE platform.menu_node (
    revision_id uuid NOT NULL REFERENCES platform.menu_revision ON DELETE CASCADE,
    menu_id uuid NOT NULL REFERENCES platform.menu_item,
    parent_id uuid,
    kind varchar(8) NOT NULL CHECK (kind IN ('group','page')),
    name varchar(64) NOT NULL CHECK (btrim(name) <> ''),
    icon varchar(80),
    sort_order integer NOT NULL DEFAULT 0,
    visible boolean NOT NULL DEFAULT true,
    enabled boolean NOT NULL DEFAULT true,
    route_name varchar(64),
    path varchar(240),
    component_key varchar(64),
    PRIMARY KEY (revision_id, menu_id),
    FOREIGN KEY (revision_id,parent_id) REFERENCES platform.menu_node(revision_id,menu_id)
        DEFERRABLE INITIALLY DEFERRED,
    UNIQUE (revision_id,route_name),
    UNIQUE (revision_id,path),
    CHECK (menu_id <> parent_id),
    CHECK ((kind = 'group' AND route_name IS NULL AND path IS NULL AND component_key IS NULL)
        OR (kind = 'page' AND route_name IS NOT NULL AND path IS NOT NULL AND component_key IS NOT NULL))
);
CREATE INDEX menu_tree ON platform.menu_node(revision_id,parent_id,sort_order,menu_id);
INSERT INTO platform.menu_revision(id,status,published_at)
VALUES ('01900000-0000-7000-8000-000000000100','published',now());
INSERT INTO platform.menu_item(id)
SELECT ('01900000-0000-7000-8000-0000000001' || lpad(n::text, 2, '0'))::uuid
FROM generate_series(1, 7) n;
INSERT INTO platform.menu_node(revision_id,menu_id,kind,name,icon,sort_order,route_name,path,component_key)
SELECT '01900000-0000-7000-8000-000000000100',
    ('01900000-0000-7000-8000-0000000001' || lpad(n::text, 2, '0'))::uuid,
    'page', name, icon, n, component, path, component
FROM (VALUES
    (1,'账号管理','UserOutlined','accounts','/system/accounts'),
    (2,'组织与人员','ApartmentOutlined','organizations','/system/organizations'),
    (3,'权限工作台','SafetyOutlined','roles','/system/roles'),
    (4,'菜单管理','MenuOutlined','menus','/system/menus'),
    (5,'字典管理','BookOutlined','dictionaries','/system/dictionaries'),
    (6,'日志中心','FileTextOutlined','logs','/system/logs'),
    (7,'门店资料','ShopOutlined','stores','/stores')
) AS seed(n,name,icon,component,path);

CREATE TABLE platform.dictionary (
    code varchar(48) PRIMARY KEY CHECK (code ~ '^[A-Z][A-Z0-9_]*$'),
    name varchar(64) NOT NULL CHECK (btrim(name) <> ''),
    description varchar(300),
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE platform.dictionary_item (
    dictionary_code varchar(48) NOT NULL REFERENCES platform.dictionary,
    code varchar(48) NOT NULL CHECK (code ~ '^[A-Z][A-Z0-9_]*$'),
    label varchar(64) NOT NULL CHECK (btrim(label) <> ''),
    sort_order integer NOT NULL DEFAULT 0,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (dictionary_code,code)
);
CREATE INDEX dictionary_item_options ON platform.dictionary_item(dictionary_code,enabled,sort_order,code);
INSERT INTO platform.dictionary(code,name) VALUES ('STORE_FORMAT','门店形态');
INSERT INTO platform.dictionary_item(dictionary_code,code,label,sort_order)
VALUES ('STORE_FORMAT','STREET','街边店',10), ('STORE_FORMAT','MALL','商场店',20);

CREATE TABLE platform.operation_log (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    action varchar(64) NOT NULL,
    target_type varchar(32) NOT NULL,
    target_id text NOT NULL,
    actor_id uuid,
    membership_id uuid,
    organization_id uuid,
    related_organization_id uuid,
    result varchar(12) NOT NULL CHECK (result IN ('ok','denied','error')),
    reason_code varchar(64),
    before_data jsonb,
    after_data jsonb,
    trace_id varchar(64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX operation_log_time ON platform.operation_log(created_at DESC,id DESC);
CREATE INDEX operation_log_org ON platform.operation_log(organization_id,created_at DESC,id DESC);
CREATE INDEX operation_log_actor ON platform.operation_log(actor_id,created_at DESC,id DESC);
CREATE INDEX operation_log_target ON platform.operation_log(target_type,target_id,created_at DESC,id DESC);
CREATE INDEX operation_log_trace ON platform.operation_log(trace_id);
CREATE INDEX auth_log_cursor ON iam.audit(created_at DESC,id DESC);
CREATE INDEX auth_log_account_cursor ON iam.audit(account_id,created_at DESC,id DESC);

CREATE SCHEMA master;
CREATE TABLE master.store (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id uuid NOT NULL UNIQUE REFERENCES iam.organization,
    code varchar(48) NOT NULL UNIQUE CHECK (btrim(code) <> ''),
    name varchar(120) NOT NULL CHECK (btrim(name) <> ''),
    format_type_code varchar(48) GENERATED ALWAYS AS ('STORE_FORMAT') STORED,
    format_code varchar(48) NOT NULL,
    address varchar(250),
    status varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (format_type_code,format_code) REFERENCES platform.dictionary_item
);
CREATE INDEX store_format ON master.store(format_code);
