-- Native storage operations reference the authoritative native_volumes row.
-- Keep generic-resource compatibility optional for canonical volumes.
DROP TRIGGER IF EXISTS operations_validate_resource_reference;
CREATE TRIGGER operations_validate_resource_reference
BEFORE INSERT ON operations
BEGIN
    SELECT RAISE(ABORT, 'operation resource not found')
    WHERE NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id)
      AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id);
END;

-- Agent commands may target a canonical service-owned resource, but their
-- scope must still match the durable operation they execute.
CREATE TRIGGER agent_commands_validate_existing_operation_resource
BEFORE UPDATE OF resource_id ON agent_commands
BEGIN
    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
    WHERE NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
    );
END;
UPDATE agent_commands SET resource_id = resource_id;
DROP TRIGGER agent_commands_validate_existing_operation_resource;

CREATE TABLE agent_commands_without_resource_fk (
    command_id TEXT PRIMARY KEY NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    resource_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_epoch TEXT NOT NULL,
    payload_fingerprint_sha256 TEXT NOT NULL,
    payload BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'running', 'succeeded', 'retryable', 'unknown_outcome', 'failed')),
    accepted_sequence INTEGER NOT NULL DEFAULT 0 CHECK (accepted_sequence >= 0),
    last_sequence INTEGER NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    provider_operation_id TEXT,
    provider_resource_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO agent_commands_without_resource_fk
SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch,
       payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence,
       provider_operation_id, provider_resource_id, created_at, updated_at
FROM agent_commands;
DROP TABLE agent_commands;
ALTER TABLE agent_commands_without_resource_fk RENAME TO agent_commands;
CREATE INDEX agent_commands_operation_idx ON agent_commands(operation_id);
CREATE INDEX agent_commands_resource_idx ON agent_commands(resource_id);

CREATE TRIGGER agent_commands_validate_operation_resource
BEFORE INSERT ON agent_commands
BEGIN
    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
    WHERE NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
    );
END;
CREATE TRIGGER agent_commands_update_validate_operation_resource
BEFORE UPDATE OF operation_id, resource_id ON agent_commands
BEGIN
    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
    WHERE NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
    );
END;
