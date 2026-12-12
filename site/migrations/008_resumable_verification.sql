-- Resumable hashing for files too large to hash in one Worker run.
-- status gains 'partial': hashing in progress across cron runs.
ALTER TABLE file_verifications ADD COLUMN resume_offset INTEGER; -- bytes hashed so far
ALTER TABLE file_verifications ADD COLUMN resume_state TEXT;     -- saved hash state (src/lib/hash-state.ts)
ALTER TABLE file_verifications ADD COLUMN total_size INTEGER;    -- file size reported by the server
