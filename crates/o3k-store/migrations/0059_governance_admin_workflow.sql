-- SPEC-0052 check 12 / SPEC-0044 EA qualification extension: bounded native
-- administrative IAM workflow. Adds durable credential lifecycle records
-- (verifier + delivery state only, never the recoverable secret) and durable
-- request identity/idempotency records for the system-scoped governance
-- mutations. Additive only; existing IAM tables are untouched.
CREATE TABLE IF NOT EXISTS governance_credentials (
    id TEXT PRIMARY KEY NOT NULL,
    principal_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('password')),
    verifier TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    disclosure_state TEXT NOT NULL CHECK (disclosure_state IN ('pending', 'disclosure-committed', 'disclosure-uncertain')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(principal_id) REFERENCES keystone_users(id) ON DELETE CASCADE
);

-- At most one active credential per principal: creation and rotation are
-- serialized through this durable constraint, never a process-local lock.
CREATE UNIQUE INDEX IF NOT EXISTS idx_governance_credentials_active_principal
    ON governance_credentials(principal_id) WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_governance_credentials_principal
    ON governance_credentials(principal_id, status);

-- Opaque caller-supplied request identity. `response_json` is the durable,
-- secret-free result so equivalent retries return the original outcome
-- without repeating a mutation or a secret delivery.
CREATE TABLE IF NOT EXISTS governance_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    action TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
