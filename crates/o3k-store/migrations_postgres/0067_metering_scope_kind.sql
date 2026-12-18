-- Durable scope kinds for metering (#1352). Scope identifiers are only unique
-- within their kind: a project literally named "system" must never share a
-- usage series or aggregate bucket with the System scope. Existing rows
-- predate kind persistence and default to the only kind accepted then:
-- project.
ALTER TABLE metering_intervals ADD COLUMN scope_kind TEXT NOT NULL DEFAULT 'project';

DROP INDEX IF EXISTS idx_metering_intervals_series;
DROP INDEX IF EXISTS idx_metering_intervals_open;
DROP INDEX IF EXISTS idx_metering_intervals_open_series;

CREATE INDEX IF NOT EXISTS idx_metering_intervals_series
    ON metering_intervals(meter_key, scope_kind, scope, resource_id, started_at_ms);
CREATE UNIQUE INDEX IF NOT EXISTS idx_metering_intervals_open
    ON metering_intervals(meter_key, scope_kind, scope, resource_id) WHERE ended_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_metering_intervals_open_series
    ON metering_intervals(meter_key, scope_kind, scope, started_at_ms) WHERE ended_at_ms IS NULL;

ALTER TABLE metering_aggregates ADD COLUMN scope_kind TEXT NOT NULL DEFAULT 'project';

DROP INDEX IF EXISTS idx_metering_aggregates_scope_bucket;
ALTER TABLE metering_aggregates DROP CONSTRAINT IF EXISTS metering_aggregates_pkey;
ALTER TABLE metering_aggregates
    ADD PRIMARY KEY (scope_kind, scope, meter_key, resource_id, bucket_start_ms);

CREATE INDEX IF NOT EXISTS idx_metering_aggregates_scope_bucket
    ON metering_aggregates(scope_kind, scope, meter_key, bucket_start_ms, resource_id);
