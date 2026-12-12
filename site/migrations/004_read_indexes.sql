-- Indexes for the hottest read paths.
--
-- D1 bills (and on the Free plan, caps) by rows read. Without these indexes
-- several common queries scan whole tables on every page view. Measured with
-- `wrangler d1 insights` on 2026-12-10, before this migration:
--   model_files lookups by version_id   ~36,000 rows per query, ~1.19B rows/day
--   hndl_assessments lookups by model     ~765 rows per query
--   model list pages                 2,000-14,000 rows per query
--
-- Every statement is IF NOT EXISTS, so re-running is safe.

-- Model page + file browser: WHERE version_id = ? [ORDER BY filename]
CREATE INDEX IF NOT EXISTS idx_model_files_version ON model_files(version_id, filename);

-- Latest HNDL assessment per model, and the risk filter on /models
CREATE INDEX IF NOT EXISTS idx_hndl_model ON hndl_assessments(model_id, assessed_at);
CREATE INDEX IF NOT EXISTS idx_hndl_risk ON hndl_assessments(risk_level, model_id);

-- Latest version per model
CREATE INDEX IF NOT EXISTS idx_model_versions_model_created ON model_versions(model_id, created_at);

-- HuggingFace sync looks models up by repo id
CREATE INDEX IF NOT EXISTS idx_models_hf_repo ON models(hf_repo_id);

-- /models sort orders, so ORDER BY ... LIMIT 20 stops after 20 rows
CREATE INDEX IF NOT EXISTS idx_models_downloads ON models(downloads);
CREATE INDEX IF NOT EXISTS idx_models_likes ON models(likes);
CREATE INDEX IF NOT EXISTS idx_models_updated ON models(updated_at);
CREATE INDEX IF NOT EXISTS idx_models_category_downloads ON models(category, downloads);

-- Explore page: recent verifications, HNDL leaderboard
CREATE INDEX IF NOT EXISTS idx_signatures_signed_at ON signatures(signed_at);
CREATE INDEX IF NOT EXISTS idx_hndl_score ON hndl_assessments(risk_score);

-- Agent activity counts
CREATE INDEX IF NOT EXISTS idx_tlog_actor ON transparency_log(actor_did);
