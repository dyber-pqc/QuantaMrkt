// Refreshes a model's file list from Hugging Face.
//
// Models queued in file_list_resync (for example the hand-seeded registry
// entries, whose file lists were never read from HF) get their current HF
// file list. When it differs from the latest version's list, a new version is
// added with that list and a platform signature; earlier versions stay as they
// are, so the history and its signatures remain checkable. Work already done
// on unchanged files carries over: a finished hash whose SHA-256 equals HF's
// is copied to the new file, and a file being hashed across runs moves to it.
//
// Runs at the start of a file verification run, inside its lock, so no file
// is being hashed while its row moves.

import { assessHndl } from './hf-sync';
import { getPlatformSigner } from './pqc-signer';
import { appendLogEntry } from './transparency';

const MAX_ATTEMPTS = 3;

export interface HfFile {
  filename: string;
  hash: string;
  size: number;
}

interface HfSibling {
  rfilename: string;
  size?: number;
  lfs?: { sha256?: string; size?: number };
}

/** The file list as hf-sync stores it: HF's LFS SHA-256 where HF has one. */
export function hfFileList(siblings: HfSibling[] | undefined): HfFile[] {
  return (siblings ?? []).map((f) => ({
    filename: f.rfilename || 'unknown',
    hash: f.lfs?.sha256 || 'pending-verification',
    size: f.lfs?.size || f.size || 0,
  }));
}

/** Next version name: 1.0.0 -> 1.1.0, v1.0.0 -> v1.1.0; skips names in use. */
export function nextVersion(current: string, taken: Set<string>): string {
  const m = /^(v?)(\d+)\.(\d+)\.(\d+)$/.exec(current);
  let candidate: string;
  let minor = m ? Number(m[3]) : 0;
  do {
    minor++;
    candidate = m ? `${m[1]}${m[2]}.${minor}.0` : `${current}-r${minor}`;
  } while (taken.has(candidate));
  return candidate;
}

function sameList(a: HfFile[], b: HfFile[]): boolean {
  if (a.length !== b.length) return false;
  const key = (f: HfFile) => `${f.filename}\u0000${f.hash}\u0000${f.size}`;
  const set = new Set(a.map(key));
  return b.every((f) => set.has(key(f)));
}

export interface ResyncResult {
  checked: number;
  versions_added: number;
  unchanged: number;
  failed: number;
  error?: string;
}

interface Queued {
  model_id: number;
  slug: string;
  hf_repo_id: string;
  framework: string | null;
  license: string | null;
  downloads: number;
}

export async function resyncFileLists(
  db: D1Database,
  limit: number,
  hfToken?: string,
): Promise<ResyncResult> {
  const result: ResyncResult = { checked: 0, versions_added: 0, unchanged: 0, failed: 0 };
  const queued = await db
    .prepare(
      `SELECT q.model_id, m.slug, m.hf_repo_id, m.framework, m.license, m.downloads
       FROM file_list_resync q JOIN models m ON m.id = q.model_id
       WHERE q.attempts < ? AND m.hf_repo_id IS NOT NULL AND m.hf_repo_id != ''
       ORDER BY q.requested_at, m.downloads DESC
       LIMIT ?`,
    )
    .bind(MAX_ATTEMPTS, limit)
    .all<Queued>();
  const rows = queued.results ?? [];
  if (rows.length === 0) return result;

  const signer = await getPlatformSigner(db);
  if (!signer) return { ...result, error: 'PQC signer unavailable' };

  const headers: Record<string, string> = { 'User-Agent': 'QuantaMrkt/1.0 (+https://quantamrkt.com)' };
  if (hfToken) headers.Authorization = `Bearer ${hfToken}`;

  const added: { slug: string; version: string; replaces: string; hf_revision: string | null; files: number; total_size: number }[] = [];

  for (const q of rows) {
    result.checked++;
    try {
      const res = await fetch(`https://huggingface.co/api/models/${q.hf_repo_id}?blobs=true`, { headers });
      if (!res.ok) throw new Error(`HF API returned ${res.status}`);
      const detail = (await res.json()) as { sha?: string; siblings?: HfSibling[] };
      const files = hfFileList(detail.siblings);
      if (files.length === 0) throw new Error('HF lists no files for this repo');

      const versions = await db
        .prepare(`SELECT id, version FROM model_versions WHERE model_id = ? ORDER BY created_at DESC, id DESC`)
        .bind(q.model_id)
        .all<{ id: number; version: string }>();
      const latest = versions.results?.[0];
      if (!latest) throw new Error('model has no version');

      const current = await db
        .prepare(
          `SELECT f.id, f.filename, f.sha3_256_hash AS hash, f.size,
                  fv.status, fv.sha256 AS computed_sha256, fv.total_size AS fv_total
           FROM model_files f LEFT JOIN file_verifications fv ON fv.file_id = f.id
           WHERE f.version_id = ?`,
        )
        .bind(latest.id)
        .all<{ id: number; filename: string; hash: string; size: number; status: string | null; computed_sha256: string | null; fv_total: number | null }>();
      const currentFiles = current.results ?? [];

      // Finalize may have replaced a stored hash with our computed SHA3, so
      // compare against what HF reported (kept in file_verifications) too.
      const hfView = currentFiles.map((f) => ({ filename: f.filename, hash: f.hash, size: f.size }));
      if (sameList(hfView, files) || (await sameAsHfReported(db, latest.id, files))) {
        await db.prepare(`DELETE FROM file_list_resync WHERE model_id = ?`).bind(q.model_id).run();
        result.unchanged++;
        continue;
      }

      const version = nextVersion(latest.version, new Set((versions.results ?? []).map((v) => v.version)));
      const totalSize = files.reduce((s, f) => s + f.size, 0);
      const manifestHash = await sha256Hex(`${q.hf_repo_id}|${detail.sha ?? ''}|${files.map((f) => f.hash).join('|')}`);
      const sig = signer.signModel(q.slug, version, files.map((f) => ({ filename: f.filename, sha3_256_hash: f.hash, size: f.size })));
      const hndl = assessHndl(totalSize, q.downloads, q.framework, q.license);
      const newVersionId = `(SELECT id FROM model_versions WHERE model_id = ? AND version = ?)`;

      const stmts: D1PreparedStatement[] = [
        db
          .prepare(
            `INSERT INTO model_versions (model_id, version, manifest_hash, file_count, total_size, r2_manifest_key, created_at)
             VALUES (?, ?, ?, ?, ?, ?, datetime('now'))`,
          )
          .bind(q.model_id, version, manifestHash, files.length, totalSize, `manifests/${q.slug}/${version}.json`),
        db
          .prepare(
            `INSERT INTO model_files (version_id, filename, sha3_256_hash, size)
             SELECT ${newVersionId}, json_extract(j.value, '$.filename'), json_extract(j.value, '$.hash'), json_extract(j.value, '$.size')
             FROM json_each(?) j`,
          )
          .bind(q.model_id, version, JSON.stringify(files)),
        db
          .prepare(
            `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
             VALUES (${newVersionId}, ?, ?, ?, ?, datetime('now'), ?, ?)`,
          )
          .bind(q.model_id, version, sig.signer_did, sig.algorithm, sig.signature_hex, sig.attestation_type, sig.message_hash, sig.public_key_hex),
        // Size drives the HNDL score; update the latest assessment in place
        // (stats count assessment rows, so adding one would double count)
        db
          .prepare(
            `UPDATE hndl_assessments SET risk_level = ?, risk_score = ?, shelf_life_years = ?, recommendation = ?, assessed_at = datetime('now')
             WHERE id = (SELECT id FROM hndl_assessments WHERE model_id = ? ORDER BY assessed_at DESC, id DESC LIMIT 1)`,
          )
          .bind(hndl.riskLevel, hndl.riskScore, hndl.shelfLifeYears, hndl.recommendation, q.model_id),
        db.prepare(`UPDATE models SET updated_at = datetime('now') WHERE id = ?`).bind(q.model_id),
      ];

      // Carry over work on files whose content is unchanged
      const byName = new Map(files.map((f) => [f.filename, f]));
      for (const old of currentFiles) {
        const next = byName.get(old.filename);
        if (!next || !/^[0-9a-f]{64}$/.test(next.hash)) continue;
        const newFileId = `(SELECT id FROM model_files WHERE version_id = ${newVersionId} AND filename = ?)`;
        if (old.status === 'done' && old.computed_sha256 === next.hash) {
          // Our own SHA-256 of the bytes equals what HF lists now
          stmts.push(
            db
              .prepare(
                `INSERT INTO file_verifications (file_id, version_id, revision, status, attempts, error, sha3_256, sha256, size_bytes,
                                                 hf_sha256, hf_match, format, scan_status, scan_findings, verified_at)
                 SELECT ${newFileId}, ${newVersionId}, revision, status, attempts, error, sha3_256, sha256, size_bytes,
                        ?, 1, format, scan_status, scan_findings, verified_at
                 FROM file_verifications WHERE file_id = ?`,
              )
              .bind(q.model_id, version, old.filename, q.model_id, version, next.hash, old.id),
          );
        } else if (old.status === 'partial' && old.fv_total === next.size) {
          // Hashing in progress moves to the new file and keeps its place
          stmts.push(
            db
              .prepare(
                `UPDATE file_verifications SET file_id = ${newFileId}, version_id = ${newVersionId}, hf_sha256 = ?
                 WHERE file_id = ?`,
              )
              .bind(q.model_id, version, old.filename, q.model_id, version, next.hash, old.id),
          );
        }
      }
      stmts.push(db.prepare(`DELETE FROM file_list_resync WHERE model_id = ?`).bind(q.model_id));

      await db.batch(stmts); // one transaction per model
      added.push({ slug: q.slug, version, replaces: latest.version, hf_revision: detail.sha ?? null, files: files.length, total_size: totalSize });
      result.versions_added++;
    } catch (err: any) {
      result.failed++;
      await db
        .prepare(`UPDATE file_list_resync SET attempts = attempts + 1, last_error = ? WHERE model_id = ?`)
        .bind(String(err?.message ?? err).slice(0, 500), q.model_id)
        .run();
    }
  }

  if (added.length > 0) {
    // One log entry per run; each new version is in the metadata
    await appendLogEntry(db, {
      action: 'registry:file_lists_resynced',
      actor_did: 'did:web:quantamrkt.com:chain:authority',
      target_type: 'system',
      target_id: 'file-resync',
      metadata: { source: 'huggingface', count: added.length, versions: added },
    });
  }
  return result;
}

/** True when HF's current list equals the hashes HF reported at verification
 *  time for this version (finalize overwrites model_files with our SHA3). */
async function sameAsHfReported(db: D1Database, versionId: number, files: HfFile[]): Promise<boolean> {
  const rows = await db
    .prepare(
      `SELECT f.filename, COALESCE(fv.hf_sha256, f.sha3_256_hash) AS hash, f.size
       FROM model_files f LEFT JOIN file_verifications fv ON fv.file_id = f.id
       WHERE f.version_id = ?`,
    )
    .bind(versionId)
    .all<HfFile>();
  return sameList(rows.results ?? [], files);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
