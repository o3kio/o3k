-- Keep durable transfer bounds in parity with the authenticated compute-agent
-- protocol. Older PostgreSQL installations capped image transfers at 64 MiB
-- even though the domain and agent accepted images up to 2 GiB.
ALTER TABLE artifact_transfers
    DROP CONSTRAINT IF EXISTS artifact_transfers_size_bytes_check,
    DROP CONSTRAINT IF EXISTS artifact_transfers_chunk_count_check,
    DROP CONSTRAINT IF EXISTS artifact_transfers_contiguous_bytes_check,
    DROP CONSTRAINT IF EXISTS artifact_transfers_next_chunk_index_check,
    ADD CONSTRAINT artifact_transfers_size_bytes_check
        CHECK (size_bytes BETWEEN 1 AND 2147483648),
    ADD CONSTRAINT artifact_transfers_chunk_count_check
        CHECK (chunk_count BETWEEN 1 AND 8192),
    ADD CONSTRAINT artifact_transfers_contiguous_bytes_check
        CHECK (contiguous_bytes BETWEEN 0 AND 2147483648),
    ADD CONSTRAINT artifact_transfers_next_chunk_index_check
        CHECK (next_chunk_index BETWEEN 0 AND 8192);
