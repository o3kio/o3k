CREATE TABLE IF NOT EXISTS image_publication (
    upload_id TEXT PRIMARY KEY NOT NULL,
    image_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    temporary_path TEXT NOT NULL,
    final_path TEXT NOT NULL,
    checksum TEXT NOT NULL,
    size INTEGER NOT NULL,
    quota_reservation_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    UNIQUE (project_id, image_id, upload_id)
);
CREATE INDEX IF NOT EXISTS idx_image_publication_phase ON image_publication(phase);
