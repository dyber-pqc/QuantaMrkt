-- Platform signing key history, so the ML-DSA-87 key can be rotated without
-- breaking verification of anything signed before.
--
-- platform_config.ml_dsa_87_public_key stays the published, active key.
-- pqc_key_history records every key (active and retired) with an id that
-- chain_blocks.signing_key_id points to. Model signatures already carry
-- their own public_key_hex.
--
-- Not idempotent (ALTER TABLE): apply once.

CREATE TABLE IF NOT EXISTS pqc_key_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_key_hex TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('active', 'retired')),
  activated_at TEXT NOT NULL,
  retired_at TEXT,
  retire_reason TEXT
);

-- At most one active key
CREATE UNIQUE INDEX IF NOT EXISTS idx_pqc_key_history_active
  ON pqc_key_history (status) WHERE status = 'active';

-- The key in use today. It first signed on 2026-06-23 (transparency log).
INSERT OR IGNORE INTO pqc_key_history (public_key_hex, status, activated_at)
SELECT value, 'active', '2026-06-23 18:34:10'
FROM platform_config WHERE key = 'ml_dsa_87_public_key';

-- Which key signed each block
ALTER TABLE chain_blocks ADD COLUMN signing_key_id INTEGER REFERENCES pqc_key_history(id);

-- Every block with a real ML-DSA-87 signature was signed with that key
-- (all 907 verified against it on 2026-12-10).
UPDATE chain_blocks
SET signing_key_id = (SELECT id FROM pqc_key_history WHERE status = 'active')
WHERE LENGTH(signature) = 9254;
