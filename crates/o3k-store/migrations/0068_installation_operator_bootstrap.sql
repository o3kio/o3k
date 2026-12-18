-- SPEC-0052 check 12 one-time initial operator bootstrap singleton latch.
-- One durable row keyed by the verified installation identity claims the
-- one-time initial-operator transition; the atomic commit and conflict
-- behaviour is defined in GovernanceRepository::bootstrap_initial_operator.
CREATE TABLE IF NOT EXISTS installation_operator_bootstrap (
    installation_id TEXT PRIMARY KEY NOT NULL,
    site_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL
);
