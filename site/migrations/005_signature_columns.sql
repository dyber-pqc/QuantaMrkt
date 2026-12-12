-- Store what is needed to verify each signature independently.
--
-- /api/v1/verify/:slug already selects these columns (and fails with
-- "no such column" without them). /api/models/:slug/sign received them from
-- the signing pipeline but had nowhere to put them, so they only survived in
-- transparency_log metadata.
--
-- Not idempotent (SQLite has no ADD COLUMN IF NOT EXISTS): apply once.

ALTER TABLE signatures ADD COLUMN message_hash TEXT;
ALTER TABLE signatures ADD COLUMN public_key_hex TEXT;

-- Recover message hashes for the existing real ML-DSA-87 signatures from the
-- transparency log entry written when each was pushed.
UPDATE signatures
SET message_hash = (
  SELECT json_extract(t.metadata, '$.message_hash')
  FROM transparency_log t
  JOIN model_versions mv ON mv.id = signatures.version_id
  JOIN models m ON m.id = mv.model_id
  WHERE t.action = 'model:pqc_signed' AND t.target_id = m.slug
  ORDER BY t.sequence_number DESC
  LIMIT 1
)
WHERE attestation_type = 'pqc_registry' AND message_hash IS NULL;

-- Between March and June 2026 the signing job generated a fresh keypair on
-- runs where none was configured, so most of these signatures were made
-- with one of 16 throwaway keys whose public halves were never stored (the
-- log keeps only a truncated fingerprint). Checked 2026-12-10: 38 of 345
-- verify with the published key; the rest cannot be verified by anyone.
--
-- Signatures whose logged key fingerprint is the published key get that key.
UPDATE signatures
SET public_key_hex = (SELECT value FROM platform_config WHERE key = 'ml_dsa_87_public_key')
WHERE attestation_type = 'pqc_registry' AND public_key_hex IS NULL
  AND message_hash IS NOT NULL
  AND (
    SELECT json_extract(t.metadata, '$.public_key_hex')
    FROM transparency_log t
    JOIN model_versions mv ON mv.id = signatures.version_id
    JOIN models m ON m.id = mv.model_id
    WHERE t.action = 'model:pqc_signed' AND t.target_id = m.slug
    ORDER BY t.sequence_number DESC
    LIMIT 1
  ) = (
    SELECT substr(value, 1, 32) || '...' || substr(value, -32)
    FROM platform_config WHERE key = 'ml_dsa_87_public_key'
  );

-- The rest are relabelled so they no longer count as platform signatures.
-- The models then have no pqc_registry signature, so the scheduled backfill
-- re-signs them with the published key.
UPDATE signatures
SET attestation_type = 'legacy_unpublished_key'
WHERE attestation_type = 'pqc_registry' AND public_key_hex IS NULL;
