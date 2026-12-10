// Scheduled registry maintenance, shared by the Cloudflare Cron Trigger
// (src/worker.ts) and the manual /api/cron/sync-all endpoint.
//
//  1. Sync top HuggingFace models (rotating categories)
//  2. Sync top HuggingFace datasets
//  3. Give unsigned models a real ML-DSA-87 signature, and re-sign blocks
//     that still carry pre-2026-12 placeholder signatures (bounded per run)
//  4. Mint a chain block once 5+ log entries are pending
//  5. Log the run itself to the transparency log

import { syncHuggingFaceModels, syncHuggingFaceDatasets } from './hf-sync';
import { createBlock, resignLegacyBlocks } from './pqc-chain';
import { signUnsignedModels } from './pqc-backfill';
import { appendLogEntry } from './transparency';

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
