CREATE TABLE iam.staff_request (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    type text NOT NULL CHECK (type IN ('onboard','disable','recover')),
    status text NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','approved','rejected','cancelled','completed')),
    organization_id uuid NOT NULL REFERENCES iam.organization,
    applicant_id uuid NOT NULL REFERENCES iam.account,
    reviewer_id uuid REFERENCES iam.account,
    account_id uuid REFERENCES iam.account,
    reason text NOT NULL CHECK (btrim(reason)<>''),
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX staff_request_org ON iam.staff_request(organization_id,status,created_at);

CREATE TABLE iam.access_request (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    type text NOT NULL CHECK (type IN ('permissions','membership')),
    status text NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','applied','rejected','cancelled')),
    applicant_id uuid NOT NULL REFERENCES iam.account,
    applicant_identity_id uuid NOT NULL REFERENCES iam.membership(id),
    reviewer_id uuid REFERENCES iam.account,
    organization_id uuid NOT NULL REFERENCES iam.organization,
    role_id uuid REFERENCES iam.role,
    membership_id uuid REFERENCES iam.membership(id),
    expected_version bigint NOT NULL,
    detail jsonb NOT NULL,
    reason text NOT NULL CHECK (btrim(reason)<>''),
    authorization_id uuid REFERENCES iam.auth_attempt ON DELETE SET NULL,
    verified_membership_id uuid REFERENCES iam.membership(id),
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (reviewer_id <> applicant_id),
    CHECK ((type='permissions' AND role_id IS NOT NULL AND membership_id IS NULL)
        OR (type='membership' AND role_id IS NULL AND membership_id IS NOT NULL))
);
CREATE INDEX access_request_org ON iam.access_request(organization_id,status,created_at);
