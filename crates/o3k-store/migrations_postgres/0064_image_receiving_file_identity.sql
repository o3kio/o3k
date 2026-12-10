ALTER TABLE image_receiving ADD COLUMN IF NOT EXISTS file_device BIGINT;
ALTER TABLE image_receiving ADD COLUMN IF NOT EXISTS file_inode BIGINT;
