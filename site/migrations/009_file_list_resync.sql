-- Models whose file list should be re-read from Hugging Face
-- (src/lib/file-resync.ts). A changed list becomes a new signed version.
CREATE TABLE IF NOT EXISTS file_list_resync (
  model_id INTEGER PRIMARY KEY REFERENCES models(id),
  requested_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT
);
