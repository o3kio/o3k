ALTER TABLE image_receiving ADD COLUMN IF NOT EXISTS expected_size BIGINT;
ALTER TABLE image_receiving ADD COLUMN IF NOT EXISTS expected_checksum TEXT;
