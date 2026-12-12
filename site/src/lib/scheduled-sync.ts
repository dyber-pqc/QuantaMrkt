// Scheduled registry maintenance, shared by the Cloudflare Cron Trigger
// (src/worker.ts) and the manual /api/cron/sync-all endpoint.
//
//  1. Sync top HuggingFace models (rotating categories)
//  2. Sync top HuggingFace datasets
//  3. Record a newly activated signing key in the transparency log, give
//     unsigned models a real ML-DSA-87 signature, and re-sign blocks and
//     models that carry placeholder or retired-key signatures (bounded)
//  4. Mint a chain block once 5+ log entries are pending
//  5. Log the run itself to the transparency log

import { syncHuggingFaceModels, syncHuggingFaceDatasets } from './hf-sync';
import { createBlock, resignLegacyBlocks } from './pqc-chain';
import { signUnsignedModels } from './pqc-backfill';
import { appendLogEntry } from './transparency';
import { keyFingerprint } from './pqc-signer';

export interface ScheduledSyncEnv {
  DB: D1Database;
  HF_MAX_MODELS?: string;
  /** Models to sign per run (default 300). ~1 ms CPU each. */
  PQC_MODELS_PER_RUN?: string;
  /** Legacy blocks to re-sign per run (default 500). */
  PQC_BLOCKS_PER_RUN?: string;
}

export async function runScheduledSync(env: ScheduledSyncEnv, trigger: 'cron' | 'http' = 'http') {
  const db = env.DB;
  const started = Date.now();
  const results: any = {
    started_at: new Date(started).toISOString(),
    trigger,
    models: null,
    datasets: null,
    pqc: null,
    block: null,
    duration_ms: 0,
  };

  try {
    results.models = await syncHuggingFaceModels(db, {
      maxModels: env.HF_MAX_MODELS ? Number(env.HF_MAX_MODELS) : undefined,
    });
  } catch (err: any) {
    results.models = { error: err.message };
  }

  try {
    results.datasets = await syncHuggingFaceDatasets(db);
  } catch (err: any) {
    results.datasets = { error: err.message };
  }

  try {
    results.key_logged = await logActiveKeyOnce(db);
  } catch (err: any) {
    results.key_logged = { error: err.message };
  }

  try {
    const models = await signUnsignedModels(db, Number(env.PQC_MODELS_PER_RUN ?? 300));
    const blocks_resigned = await resignLegacyBlocks(db, Number(env.PQC_BLOCKS_PER_RUN ?? 500));
    results.pqc = { models_signed: models.signed, more_remaining: models.more_remaining, blocks_resigned, error: models.error };
  } catch (err: any) {
    results.pqc = { error: err.message };
  }

  try {
    const pending = await db
      .prepare(
        `SELECT COUNT(*) as cnt FROM transparency_log
         WHERE sequence_number > COALESCE((SELECT MAX(entry_range_end) FROM chain_blocks), 0)`,
      )
      .first<{ cnt: number }>();

    if (pending && pending.cnt >= 5) {
      const block = await createBlock(db);
      results.block = { minted: !!block, block_number: block?.block_number, entry_count: block?.entries_count };
    } else {
      results.block = {
        minted: false,
        pending_entries: pending?.cnt || 0,
        reason: 'Not enough pending entries (need 5+)',
      };
    }
  } catch (err: any) {
    results.block = { error: err.message };
  }

  results.duration_ms = Date.now() - started;

  await appendLogEntry(db, {
    action: 'cron:sync-completed',
    actor_did: 'did:quantamrkt:cron:hourly-sync',
    target_type: 'system',
    target_id: 'hf-sync',
    metadata: {
      trigger,
      models_created: results.models?.created ?? 0,
      models_updated: results.models?.updated ?? 0,
      datasets_created: results.datasets?.created ?? 0,
      datasets_updated: results.datasets?.updated ?? 0,
      pqc_models_signed: results.pqc?.models_signed ?? 0,
      pqc_blocks_resigned: results.pqc?.blocks_resigned ?? 0,
      duration_ms: results.duration_ms,
      block_minted: results.block?.minted ?? false,
    },
  });

  return results;
}

/**
 * Append one 'platform:key_activated' log entry per signing key, the first
 * time a run sees it active. The entry lands in the next block, so the chain
 * itself records when each key took over and which key it replaced.
 */
async function logActiveKeyOnce(db: D1Database): Promise<boolean> {
  const key = await db
    .prepare(
      `SELECT h.id, h.public_key_hex, h.activated_at,
              (SELECT p.id FROM pqc_key_history p WHERE p.status = 'retired'
               ORDER BY p.retired_at DESC LIMIT 1) AS replaces_id
       FROM pqc_key_history h
       WHERE h.status = 'active'
         AND NOT EXISTS (
           SELECT 1 FROM transparency_log t
           WHERE t.action = 'platform:key_activated' AND t.target_id = CAST(h.id AS TEXT)
         )`,
    )
    .first<{ id: number; public_key_hex: string; activated_at: string; replaces_id: number | null }>();
  if (!key) return false;
  await appendLogEntry(db, {
    action: 'platform:key_activated',
    actor_did: 'did:web:quantamrkt.com:chain:authority',
    target_type: 'system',
    target_id: String(key.id),
    metadata: {
      algorithm: 'ML-DSA-87',
      key_id: key.id,
      public_key_sha3_256: keyFingerprint(key.public_key_hex),
      activated_at: key.activated_at,
      replaces_key_id: key.replaces_id,
    },
  });
  return true;
}
