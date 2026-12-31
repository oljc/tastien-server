-- Complete baseline for a new database.
-- Spring Session JDBC 4.2 PostgreSQL storage. Only Flyway manages schema creation.
CREATE TABLE spring_session (
    primary_id char(36) PRIMARY KEY,
    session_id char(36) NOT NULL UNIQUE,
    creation_time bigint NOT NULL,
    last_access_time bigint NOT NULL,
    max_inactive_interval int NOT NULL,
    expiry_time bigint NOT NULL,
    principal_name varchar(100)
);
CREATE INDEX session_expiry ON spring_session (expiry_time);
CREATE INDEX session_principal ON spring_session (principal_name);

CREATE TABLE spring_session_attributes (
    session_primary_id char(36) NOT NULL REFERENCES spring_session ON DELETE CASCADE,
    attribute_name varchar(200) NOT NULL,
    attribute_bytes bytea NOT NULL,
    PRIMARY KEY (session_primary_id, attribute_name)
);

CREATE SCHEMA iam;

CREATE TABLE iam.account (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    username text NOT NULL UNIQUE CHECK (btrim(username) <> ''),
    nickname text NOT NULL,
    avatar text,
    employee_id uuid,
    enabled boolean NOT NULL DEFAULT true,
    mfa_required boolean NOT NULL DEFAULT false,
    authorization_version bigint NOT NULL DEFAULT 1 CHECK (authorization_version > 0),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','active','disabled','closed','recovering')),
    auth_version bigint NOT NULL DEFAULT 1,
    activated_at timestamptz,
    disabled_at timestamptz,
    closed_at timestamptz,
    last_login_at timestamptz,
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1
);

-- The bootstrap supports direct affiliations only. No implicit descendant access.
CREATE TABLE iam.organization (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    type text NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE iam.membership (
    id uuid NOT NULL UNIQUE DEFAULT uuidv7(),
    account_id uuid NOT NULL REFERENCES iam.account,
    organization_id uuid NOT NULL REFERENCES iam.organization,
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    PRIMARY KEY (account_id, organization_id),
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE TABLE iam.role (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    code text NOT NULL UNIQUE,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE iam.membership_role (
    account_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    role_id uuid NOT NULL REFERENCES iam.role,
    PRIMARY KEY (account_id, organization_id, role_id),
    FOREIGN KEY (account_id, organization_id) REFERENCES iam.membership ON DELETE CASCADE
);

CREATE TABLE iam.permission (
    code text PRIMARY KEY CHECK (code ~ '^[a-z]+(:[a-z]+){2}$'),
    resource_type text NOT NULL
);

CREATE TABLE iam.role_permission (
    role_id uuid NOT NULL REFERENCES iam.role,
    permission_code text NOT NULL REFERENCES iam.permission,
    denied boolean NOT NULL DEFAULT false,
    PRIMARY KEY (role_id, permission_code)
);

INSERT INTO iam.permission (code, resource_type) VALUES ('session:context:view', 'session');

CREATE SCHEMA challenge;

CREATE UNIQUE INDEX account_login ON iam.account(lower(username));
INSERT INTO iam.permission(code,resource_type)
SELECT 'iam:account:' || action,'account' FROM unnest(ARRAY['view','create','edit','password','recover','disable','close','revoke','audit']) action;

CREATE TABLE iam.credential (
 id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid NOT NULL REFERENCES iam.account,
 type text NOT NULL CHECK(type IN ('password','temporary','recovery')),
 hash text NOT NULL CHECK(hash LIKE '$argon2id$%'),
 expires_at timestamptz, revoked_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(), created_by uuid
);
CREATE UNIQUE INDEX credential_current ON iam.credential(account_id,type) WHERE revoked_at IS NULL;
CREATE TABLE iam.phone (
    id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid NOT NULL REFERENCES iam.account,
    cipher bytea NOT NULL, digest bytea NOT NULL, tail varchar(4) NOT NULL, key_id text NOT NULL,
    status text NOT NULL CHECK(status IN ('reserved','verified','released')),
    verified_at timestamptz, released_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX phone_current ON iam.phone(digest) WHERE status <> 'released';
CREATE UNIQUE INDEX phone_account ON iam.phone(account_id) WHERE status <> 'released';

CREATE TABLE iam.session (
    id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid NOT NULL REFERENCES iam.account,
    identity_id uuid REFERENCES iam.membership(id) ON DELETE SET NULL,
    client text NOT NULL, method text NOT NULL, device_name text, device_hash bytea, ip inet, ua text,
    signing_key text NOT NULL,
    auth_version bigint NOT NULL, context_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz NOT NULL DEFAULT now(),
    idle_until timestamptz NOT NULL, expires_at timestamptz NOT NULL, revoked_at timestamptz, reason text
);
CREATE INDEX session_account ON iam.session(account_id) WHERE revoked_at IS NULL;
CREATE TABLE iam.token (
    id uuid PRIMARY KEY DEFAULT uuidv7(), session_id uuid NOT NULL REFERENCES iam.session ON DELETE CASCADE,
    family_id uuid NOT NULL, parent_id uuid, type text NOT NULL, digest bytea UNIQUE NOT NULL,
    expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz
);
CREATE INDEX token_session ON iam.token(session_id);

CREATE TABLE iam.auth_attempt (
    id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid REFERENCES iam.account,
    scene text NOT NULL, step text NOT NULL DEFAULT 'start', client text NOT NULL,
    binding_hash bytea NOT NULL, auth_version bigint, operator_session uuid,
    phone bytea, expires_at timestamptz NOT NULL DEFAULT now()+interval '10 minutes',
    used_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX authorization_expiry ON iam.auth_attempt(expires_at);
CREATE TABLE iam.challenge (
    id uuid PRIMARY KEY DEFAULT uuidv7(), authorization_id uuid NOT NULL REFERENCES iam.auth_attempt ON DELETE CASCADE,
    type text NOT NULL, purpose text NOT NULL, target_hash bytea, digest bytea NOT NULL,
    attempts int NOT NULL DEFAULT 0, expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz
);
CREATE INDEX challenge_target ON iam.challenge(target_hash,purpose);
CREATE INDEX challenge_authorization ON iam.challenge(authorization_id);
CREATE TABLE iam.auth_grant (
    id uuid PRIMARY KEY DEFAULT uuidv7(), authorization_id uuid NOT NULL REFERENCES iam.auth_attempt ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES iam.account, purpose text NOT NULL, digest bytea NOT NULL UNIQUE,
    auth_version bigint NOT NULL, expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz
);
CREATE INDEX grant_authorization ON iam.auth_grant(authorization_id);
CREATE TABLE iam.rate_limit (
    policy text NOT NULL, subject_hash bytea NOT NULL, window_start timestamptz NOT NULL DEFAULT now(),
    count int NOT NULL DEFAULT 1, blocked_until timestamptz, expires_at timestamptz NOT NULL,
    PRIMARY KEY(policy,subject_hash)
);
CREATE TABLE iam.audit (
    id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid, session_id uuid, operator_id uuid,
    event text NOT NULL, result text NOT NULL, reason text, ip inet, client text, trace_id text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_user ON iam.audit(account_id,created_at DESC);
CREATE TABLE iam.recovery (
    id uuid PRIMARY KEY DEFAULT uuidv7(), account_id uuid NOT NULL REFERENCES iam.account,
    operator_id uuid NOT NULL, status text NOT NULL, reason text NOT NULL, review_ref text NOT NULL,
    expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE SCHEMA notify;
CREATE TABLE notify.sms (
    id uuid PRIMARY KEY DEFAULT uuidv7(), challenge_id uuid REFERENCES iam.challenge ON DELETE SET NULL,
    template text NOT NULL, payload bytea, provider text, status text NOT NULL DEFAULT 'queued',
    attempts int NOT NULL DEFAULT 0, retry_at timestamptz DEFAULT now(), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sms_pending ON notify.sms(retry_at) WHERE status='queued';

INSERT INTO iam.role(code,name) VALUES ('IAM_MEMBER','平台成员'),('IAM_ADMIN','平台账号管理员');
INSERT INTO iam.role_permission(role_id,permission_code)
SELECT id,'session:context:view' FROM iam.role WHERE code IN ('IAM_ADMIN','IAM_MEMBER');
INSERT INTO iam.role_permission(role_id,permission_code)
SELECT r.id,p.code FROM iam.role r CROSS JOIN iam.permission p
WHERE r.code='IAM_ADMIN' AND p.code LIKE 'iam:account:%';

CREATE INDEX audit_cleanup ON iam.audit(created_at);
CREATE INDEX session_expiry ON iam.session(idle_until);
CREATE INDEX session_absolute_expiry ON iam.session(expires_at);
CREATE INDEX token_expiry ON iam.token(expires_at) WHERE type='access';
CREATE INDEX rate_limit_expiry ON iam.rate_limit(expires_at);

CREATE TABLE challenge.login_captcha (
    session_id char(36) PRIMARY KEY,
    verifier bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX login_captcha_expiry ON challenge.login_captcha(expires_at);
