-- ADR-0194 authenticated remote EA host enrollment: durable per-attempt
-- bootstrap credentials (verifier only) and tuple-bound enrollment grants.
-- Additive: creates new tables and indexes only; no existing row is rewritten.
-- Partial unique indexes give PostgreSQL the same conflict semantics as SQLite.

CREATE TABLE IF NOT EXISTS remote_enrollment_credentials (
    credential_id TEXT PRIMARY KEY NOT NULL,
    installation_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    -- Salted verifier: "v1$<salt-hex>$<sha256-hex(salt || credential)>".
    -- The bearer credential itself is never persisted.
    verifier TEXT NOT NULL,
    bound_grant_id TEXT,
    pinned_agent_id TEXT NOT NULL DEFAULT '',
    pinned_agent_epoch TEXT NOT NULL DEFAULT '',
    pinned_csr_sha256 TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked', 'consumed', 'expired')),
    created_at_unix_ms BIGINT NOT NULL CHECK (created_at_unix_ms >= 0),
    expires_at_unix_ms BIGINT NOT NULL CHECK (expires_at_unix_ms >= created_at_unix_ms),
    updated_at_unix_ms BIGINT NOT NULL CHECK (updated_at_unix_ms >= 0)
);
CREATE INDEX IF NOT EXISTS remote_enrollment_credentials_host_idx
    ON remote_enrollment_credentials(installation_id, site_id, pinned_agent_id, pinned_agent_epoch);

CREATE TABLE IF NOT EXISTS remote_enrollment_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    installation_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    credential_id TEXT NOT NULL REFERENCES remote_enrollment_credentials(credential_id),
    agent_id TEXT NOT NULL,
    agent_epoch TEXT NOT NULL,
    csr_sha256 TEXT NOT NULL CHECK (length(csr_sha256) = 64),
    -- Transport artifact retained solely so the controller can re-submit
    -- the exact fingerprint-bound CSR to the root-only issuer; the SHA-256
    -- fingerprint remains the only durable authority.
    csr_pem TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'issued', 'issuing', 'certificate_bound', 'provider_pending',
        'provider_applied', 'consumed', 'expired', 'revoked', 'rejected'
    )),
    certificate_fingerprint_sha256 TEXT,
    certificate_chain_pem TEXT,
    certificate_ca_pem TEXT,
    certificate_expires_at_unix_ms BIGINT,
    attempt_id TEXT,
    issuer_error TEXT,
    provider_operation_id TEXT,
    provider_id TEXT,
    -- 'pending' | 'applied' | 'unknown' | terminal failure reason category.
    provider_result TEXT,
    rejection_reason TEXT,
    created_at_unix_ms BIGINT NOT NULL CHECK (created_at_unix_ms >= 0),
    expires_at_unix_ms BIGINT NOT NULL CHECK (expires_at_unix_ms >= created_at_unix_ms),
    updated_at_unix_ms BIGINT NOT NULL CHECK (updated_at_unix_ms >= 0),
    consumed_at_unix_ms BIGINT CHECK (consumed_at_unix_ms >= 0)
);
-- ADR-0194: at most one non-terminal grant per exact enrollment tuple.
CREATE UNIQUE INDEX IF NOT EXISTS remote_enrollment_grants_active_tuple_uidx
    ON remote_enrollment_grants(installation_id, site_id, agent_id, agent_epoch, csr_sha256)
    WHERE state NOT IN ('expired', 'revoked', 'rejected', 'consumed');
-- ADR-0194: at most one completed enrollment per (installation, site, agent, epoch).
CREATE UNIQUE INDEX IF NOT EXISTS remote_enrollment_grants_consumed_host_uidx
    ON remote_enrollment_grants(installation_id, site_id, agent_id, agent_epoch)
    WHERE state = 'consumed';
CREATE INDEX IF NOT EXISTS remote_enrollment_grants_credential_idx
    ON remote_enrollment_grants(credential_id);
CREATE INDEX IF NOT EXISTS remote_enrollment_grants_host_idx
    ON remote_enrollment_grants(installation_id, site_id, agent_id, agent_epoch);

-- Bounded two-identity replacement operations (ADR-0194 lifecycle contract).
CREATE TABLE IF NOT EXISTS remote_host_replacements (
    operation_id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT NOT NULL,
    block_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    expected_generation BIGINT NOT NULL CHECK (expected_generation >= 0),
    request_json TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN (
        'accepted', 'fencing', 'old_removed', 'provider_pending',
        'provider_applied', 'completed', 'rejected', 'unknown'
    )),
    provider_state TEXT NOT NULL,
    old_identity_fenced INTEGER NOT NULL CHECK (old_identity_fenced IN (0, 1)),
    old_identity_revoked INTEGER NOT NULL CHECK (old_identity_revoked IN (0, 1)),
    audit_event_id TEXT NOT NULL,
    blockers_json TEXT NOT NULL DEFAULT '[]',
    created_at_unix_ms BIGINT NOT NULL CHECK (created_at_unix_ms >= 0),
    updated_at_unix_ms BIGINT NOT NULL CHECK (updated_at_unix_ms >= 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS remote_host_replacements_key_uidx
    ON remote_host_replacements(block_id, idempotency_key);
