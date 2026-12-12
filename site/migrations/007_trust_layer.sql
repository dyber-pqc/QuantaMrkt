-- Trust layer: independent file hashing and scanning, an external witness
-- for chain heads, and publisher identity tied to Hugging Face namespaces.
-- Idempotent (CREATE ... IF NOT EXISTS only).

-- ---------------------------------------------------------------------------
-- Independent file verification
-- ---------------------------------------------------------------------------
-- One row per model file that QuantaMrkt downloaded and hashed itself.
-- Once every file of a version has a row, model_files.sha3_256_hash is set
-- to the computed SHA3-256 (the column finally holds what its name says),
-- the registry signature is re-made over the new hashes, and a signed
-- verification record is written to verification_records.
CREATE TABLE IF NOT EXISTS file_verifications (
  file_id INTEGER PRIMARY KEY REFERENCES model_files(id),
  version_id INTEGER NOT NULL REFERENCES model_versions(id),
  revision TEXT,              -- Hugging Face commit the file was fetched at
  status TEXT NOT NULL,       -- done | error | too_large | gated | missing
  attempts INTEGER NOT NULL DEFAULT 1,
  error TEXT,
  sha3_256 TEXT,              -- computed by QuantaMrkt
  sha256 TEXT,                -- computed by QuantaMrkt
  size_bytes INTEGER,         -- bytes actually received
  hf_sha256 TEXT,             -- SHA-256 Hugging Face reported at sync time
  hf_match INTEGER,           -- 1 = HF's hash matches the bytes, 0 = mismatch, NULL = HF gave none
  format TEXT,                -- safetensors | gguf | pickle | torch-zip | ...
  scan_status TEXT,           -- clean | suspicious | unsafe | not_scanned | not_applicable
  scan_findings TEXT,         -- JSON array of strings
  verified_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_verifications_version ON file_verifications (version_id);

-- Models someone asked to have verified now (outside the top-N rotation)
CREATE TABLE IF NOT EXISTS verification_requests (
  model_id INTEGER PRIMARY KEY REFERENCES models(id),
  requested_at TEXT NOT NULL
);

-- Signed records. record_json is exactly the signed text:
-- message_hash = SHA3-256(record_json bytes), signature = ML-DSA-87 over it.
CREATE TABLE IF NOT EXISTS verification_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version_id INTEGER NOT NULL REFERENCES model_versions(id),
  kind TEXT NOT NULL,          -- 'files_v1'
  record_json TEXT NOT NULL,
  message_hash TEXT NOT NULL,
  signature_hex TEXT NOT NULL,
  public_key_hex TEXT NOT NULL,
  key_id INTEGER REFERENCES pqc_key_history(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verification_records_version ON verification_records (version_id, id);

-- ---------------------------------------------------------------------------
-- External witness for chain heads (Sigstore Rekor)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chain_witness (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  block_number INTEGER NOT NULL,
  block_hash TEXT NOT NULL,
  artifact TEXT NOT NULL,       -- the exact text whose SHA-256 was logged
  artifact_sha256 TEXT NOT NULL,
  log_url TEXT NOT NULL,        -- Rekor instance
  log_uuid TEXT NOT NULL,
  log_index INTEGER NOT NULL,
  integrated_time INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chain_witness_block ON chain_witness (block_number);

-- ---------------------------------------------------------------------------
-- Publisher identity
-- ---------------------------------------------------------------------------
-- A Hugging Face namespace proves control of ML-DSA-87 keys by publishing
-- them in <namespace>/quantamrkt-publisher (only members can create repos
-- there). Re-checked daily; a key removed from the file is revoked.
CREATE TABLE IF NOT EXISTS publishers (
  org TEXT PRIMARY KEY COLLATE NOCASE,
  proof_repo TEXT NOT NULL,
  proof_revision TEXT,
  status TEXT NOT NULL,          -- verified | failed
  verified_at TEXT,
  last_checked_at TEXT NOT NULL,
  last_error TEXT
);

CREATE TABLE IF NOT EXISTS publisher_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org TEXT NOT NULL COLLATE NOCASE REFERENCES publishers(org),
  public_key_hex TEXT NOT NULL,
  fingerprint TEXT NOT NULL,     -- SHA3-256 of the key bytes
  added_at TEXT NOT NULL,
  revoked_at TEXT,
  UNIQUE (org, public_key_hex)
);
CREATE INDEX IF NOT EXISTS idx_publisher_keys_key ON publisher_keys (public_key_hex);
