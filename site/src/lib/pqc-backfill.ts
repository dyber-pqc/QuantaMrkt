// Gives every registry entry a real ML-DSA-87 signature over its current
// file manifest. Runs a bounded slice on each scheduled run until done.

import { getPlatformSigner } from './pqc-signer';
import { appendLogEntry } from './transparency';

export interface BackfillResult {
  signed: number;
  /** True when more unsigned models remain after this run. */
  more_remaining: boolean;
  error?: string;
}

/** Sign up to `limit` models whose latest version has no pqc_registry
 *  signature by the active key (never signed, or signed by a retired key). */
export async function signUnsignedModels(db: D1Database, limit: number): Promise<BackfillResult> {
  if (limit <= 0) return { signed: 0, more_remaining: false };
  const signer = await getPlatformSigner(db);
  if (!signer) return { signed: 0, more_remaining: true, error: "PQC signer unavailable" };

  const todo = await db
    .prepare(
      `SELECT m.id AS model_id, m.slug, mv.id AS version_id, mv.version
       FROM models m
       JOIN model_versions mv ON mv.id = (
         SELECT id FROM model_versions WHERE model_id = m.id ORDER BY created_at DESC LIMIT 1
       )
       WHERE NOT EXISTS (
         SELECT 1 FROM signatures s
         WHERE s.version_id = mv.id AND s.attestation_type = 'pqc_registry' AND s.public_key_hex = ?
       )
       ORDER BY m.downloads DESC
       LIMIT ?`,
    )
    .bind(signer.publicKeyHex, limit + 1) // +1 tells us whether more remain
    .all<{ model_id: number; slug: string; version_id: number; version: string }>();

  const rows = todo.results ?? [];
  const batch = rows.slice(0, limit);
  if (batch.length === 0) return { signed: 0, more_remaining: false };

  const files = await db
    .prepare(
      `SELECT version_id, filename, sha3_256_hash, size FROM model_files
       WHERE version_id IN (SELECT value FROM json_each(?))`,
    )
    .bind(JSON.stringify(batch.map((r) => r.version_id)))
    .all<{ version_id: number; filename: string; sha3_256_hash: string | null; size: number }>();

  const filesByVersion = new Map<number, { filename: string; sha3_256_hash: string | null; size: number }[]>();
  for (const f of files.results ?? []) {
    const list = filesByVersion.get(f.version_id) ?? [];
    list.push(f);
    filesByVersion.set(f.version_id, list);
  }

  const stmts: D1PreparedStatement[] = [];
  for (const r of batch) {
    const sig = signer.signModel(r.slug, r.version, filesByVersion.get(r.version_id) ?? []);
    stmts.push(
      // A platform signature by a retired key stays on record, relabelled
      db
        .prepare(
          `UPDATE signatures SET attestation_type = 'pqc_registry_retired'
           WHERE version_id = ? AND attestation_type = 'pqc_registry'`,
        )
        .bind(r.version_id),
      db
        .prepare(
          `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
           VALUES (?, ?, ?, ?, ?, datetime('now'), ?, ?)`,
        )
        .bind(r.version_id, sig.signer_did, sig.algorithm, sig.signature_hex, sig.attestation_type, sig.message_hash, sig.public_key_hex),
      db.prepare('UPDATE models SET verified = 1 WHERE id = ?').bind(r.model_id),
    );
  }
  await db.batch(stmts);

  // One log entry per run (not per model) keeps the log and block count small
  await appendLogEntry(db, {
    action: 'registry:pqc_signed',
    actor_did: 'did:web:quantamrkt.com:chain:authority',
    target_type: 'system',
    target_id: 'pqc-backfill',
    metadata: { algorithm: 'ML-DSA-87', count: batch.length, slugs: batch.map((r) => r.slug) },
  });

  return { signed: batch.length, more_remaining: rows.length > limit };
}
