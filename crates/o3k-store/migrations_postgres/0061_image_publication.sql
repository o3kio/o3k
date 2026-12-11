CREATE TABLE IF NOT EXISTS image_publication (
    upload_id UUID PRIMARY KEY NOT NULL,
    image_id UUID NOT NULL,
    project_id TEXT NOT NULL,
    temporary_path TEXT NOT NULL,
    final_path TEXT NOT NULL,
    checksum TEXT NOT NULL,
    size BIGINT NOT NULL,
    quota_reservation_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    UNIQUE (project_id, image_id, upload_id)
);
CREATE INDEX IF NOT EXISTS idx_image_publication_phase ON image_publication(phase);
