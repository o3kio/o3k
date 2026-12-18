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

-- SQLite cannot alter a primary key in place. Rebuild the aggregate table so
-- the kind participates in both the primary key and the bounded-read index.
CREATE TABLE metering_aggregates_v2 (
    scope_kind TEXT NOT NULL DEFAULT 'project',
    scope TEXT NOT NULL,
    meter_key TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    bucket_start_ms BIGINT NOT NULL,
    bucket_width_ms BIGINT NOT NULL,
    quantity_millis BIGINT NOT NULL CHECK (quantity_millis >= 0),
    PRIMARY KEY (scope_kind, scope, meter_key, resource_id, bucket_start_ms)
);

INSERT INTO metering_aggregates_v2
    (scope_kind, scope, meter_key, resource_id, bucket_start_ms, bucket_width_ms, quantity_millis)
SELECT 'project', scope, meter_key, resource_id, bucket_start_ms, bucket_width_ms, quantity_millis
FROM metering_aggregates;

DROP TABLE metering_aggregates;
ALTER TABLE metering_aggregates_v2 RENAME TO metering_aggregates;

CREATE INDEX IF NOT EXISTS idx_metering_aggregates_scope_bucket
    ON metering_aggregates(scope_kind, scope, meter_key, bucket_start_ms, resource_id);
