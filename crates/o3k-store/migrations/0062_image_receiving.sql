CREATE TABLE IF NOT EXISTS image_receiving (upload_id TEXT PRIMARY KEY NOT NULL, image_id TEXT NOT NULL, project_id TEXT NOT NULL, temporary_path TEXT NOT NULL, final_path TEXT NOT NULL, UNIQUE (project_id, image_id, upload_id));
CREATE INDEX IF NOT EXISTS idx_image_receiving_project ON image_receiving(project_id);
