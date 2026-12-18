-- Durable scope kinds for audit events (#1352). Scope identifiers are only
-- unique within their kind (a project literally named "system" must never
-- collide with the System scope). Existing rows predate scope-kind
-- persistence and default to the only kind accepted then: project.
ALTER TABLE audit_events ADD COLUMN effective_scope_kind TEXT NOT NULL DEFAULT 'project';
ALTER TABLE audit_events ADD COLUMN owner_scope_kind TEXT;

DROP INDEX IF EXISTS idx_audit_scope_time;
DROP INDEX IF EXISTS idx_audit_operation;
DROP INDEX IF EXISTS idx_audit_scope_service_event;
DROP INDEX IF EXISTS idx_audit_scope_action_event;
DROP INDEX IF EXISTS idx_audit_scope_outcome_event;
DROP INDEX IF EXISTS idx_audit_scope_principal_event;
DROP INDEX IF EXISTS idx_audit_scope_request_event;
DROP INDEX IF EXISTS idx_audit_scope_audit_event;
DROP INDEX IF EXISTS idx_audit_scope_resource_event;

CREATE INDEX IF NOT EXISTS idx_audit_scope_time
    ON audit_events(effective_scope_kind, effective_scope, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_operation
    ON audit_events(effective_scope_kind, effective_scope, operation_id, timestamp, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_service_event
    ON audit_events(effective_scope_kind, effective_scope, service, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_action_event
    ON audit_events(effective_scope_kind, effective_scope, action, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_outcome_event
    ON audit_events(effective_scope_kind, effective_scope, outcome, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_principal_event
    ON audit_events(effective_scope_kind, effective_scope, principal_id, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_request_event
    ON audit_events(effective_scope_kind, effective_scope, request_id, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_audit_event
    ON audit_events(effective_scope_kind, effective_scope, audit_id, event_id);
CREATE INDEX IF NOT EXISTS idx_audit_scope_resource_event
    ON audit_events(effective_scope_kind, effective_scope, resource_type, resource_id, event_id);
