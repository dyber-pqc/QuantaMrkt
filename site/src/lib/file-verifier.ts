// Independent file verification: QuantaMrkt downloads model files from
// Hugging Face itself, hashes them (SHA3-256 and SHA-256) and scans them,
// instead of trusting the hashes Hugging Face reports.
//
// Runs on its own cron (see src/worker.ts). Each run:
//   1. picks files that have not been verified yet: models someone asked for
//      first (verification_requests), then the top VERIFY_TOP_MODELS models
//      by downloads; small files first within a model
//   2. streams each file from huggingface.co pinned to the repo's current
//      commit, hashing and scanning in one pass (nothing is stored)
//   3. records the result in file_verifications
//   4. finalizes every version whose files are all done: model_files gets
//      the computed SHA3-256, the registry signature is re-made over the new
//      hashes, and a signed verification record plus a transparency log
//      entry are written
//
// Budgets (per run): VERIFY_BYTES_PER_RUN_GB (default 2), a wall-clock
// budget of ~11 minutes, and VERIFY_MAX_FILE_GB (default 1.5) per file.
// Hashing in JavaScript measured 30-100 CPU-seconds per GB on Cloudflare
// (it varies by machine), and a run is killed at 300 s of CPU, so a file
// must fit in one run even on a slow machine;
// larger files are recorded as too_large. Gated repos need HF_TOKEN.

import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { FileScanner, SCANNER_VERSION, worstStatus, type ScanStatus } from './model-scan';
import { getPlatformSigner, toHex } from './pqc-signer';
import { appendLogEntry } from './transparency';

export interface FileVerifyEnv {
  DB: D1Database;
  HF_TOKEN?: string;
  VERIFY_TOP_MODELS?: string;
  VERIFY_MAX_FILE_GB?: string;
  VERIFY_BYTES_PER_RUN_GB?: string;
}

const GB = 1024 ** 3;
const WALL_BUDGET_MS = 11 * 60 * 1000;
const MAX_FILES_PER_RUN = 120;
const MAX_ATTEMPTS = 3;
const LOCK_KEY = 'file_verify_lock';

interface Candidate {
  file_id: number;
  filename: string;
  size: number;
  hash: string;
  version_id: number;
  model_id: number;
  slug: string;
  hf_repo_id: string;
  attempts: number | null;
}

export interface FileVerifyResult {
  files_checked: number;
  bytes: number;
  by_status: Record<string, number>;
  versions_finalized: number;
  skipped?: string;
  error?: string;
}

const HEX64 = /^[0-9a-f]{64}$/;

function hfHeaders(env: FileVerifyEnv): Record<string, string> {
  const h: Record<string, string> = { 'User-Agent': 'QuantaMrkt-Verifier/1.0' };
  if (env.HF_TOKEN) h.Authorization = `Bearer ${env.HF_TOKEN}`;
  return h;
}

function resolveUrl(repo: string, revision: string, filename: string): string {
  const path = filename.split('/').map(encodeURIComponent).join('/');
  return `https://huggingface.co/${repo}/resolve/${revision}/${path}`;
}

/** Single-runner lease so overlapping cron runs don't hash the same files. */
async function acquireLock(db: D1Database, ms: number): Promise<boolean> {
  const now = new Date();
  const until = new Date(now.getTime() + ms).toISOString();
  await db
    .prepare(`INSERT OR IGNORE INTO platform_config (key, value, updated_at) VALUES (?, '1970-01-01T00:00:00.000Z', datetime('now'))`)
    .bind(LOCK_KEY)
    .run();
  const res = await db
    .prepare(`UPDATE platform_config SET value = ?, updated_at = datetime('now') WHERE key = ? AND value < ?`)
    .bind(until, LOCK_KEY, now.toISOString())
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

async function releaseLock(db: D1Database): Promise<void> {
  await db
    .prepare(`UPDATE platform_config SET value = '1970-01-01T00:00:00.000Z' WHERE key = ?`)
    .bind(LOCK_KEY)
    .run();
}

async function pickCandidates(db: D1Database, topModels: number): Promise<Candidate[]> {
  const rows = await db
    .prepare(
      `WITH targets AS (
         SELECT m.id AS model_id, m.slug, m.hf_repo_id, m.downloads,
                (SELECT requested_at FROM verification_requests r WHERE r.model_id = m.id) AS requested_at,
                (SELECT id FROM model_versions WHERE model_id = m.id ORDER BY created_at DESC LIMIT 1) AS version_id
         FROM models m
         WHERE COALESCE(m.category, 'model') != 'dataset' AND m.hf_repo_id IS NOT NULL AND m.hf_repo_id != ''
           AND (m.id IN (SELECT model_id FROM verification_requests)
                OR m.id IN (SELECT id FROM models WHERE COALESCE(category, 'model') != 'dataset'
                            ORDER BY downloads DESC LIMIT ?))
       )
       SELECT f.id AS file_id, f.filename, f.size, f.sha3_256_hash AS hash, t.version_id, t.model_id,
              t.slug, t.hf_repo_id, fv.attempts
       FROM targets t
       JOIN model_files f ON f.version_id = t.version_id
       LEFT JOIN file_verifications fv ON fv.file_id = f.id
       WHERE fv.file_id IS NULL
          OR (fv.status = 'error' AND fv.attempts < ? AND fv.verified_at < datetime('now', '-1 hour'))
          OR (fv.status = 'gated' AND fv.verified_at < datetime('now', '-1 day'))
       ORDER BY t.requested_at IS NULL, t.requested_at, t.downloads DESC, t.model_id, f.size
       LIMIT ?`,
    )
    .bind(topModels, MAX_ATTEMPTS, MAX_FILES_PER_RUN)
    .all<Candidate>();
  return rows.results ?? [];
}

interface FileOutcome {
  status: 'done' | 'error' | 'too_large' | 'gated' | 'missing' | 'deferred';
  error?: string;
  revision?: string;
  sha3?: string;
  sha2?: string;
  bytes?: number;
  format?: string;
  scanStatus?: ScanStatus;
  findings?: string[];
}

async function hashFile(
  env: FileVerifyEnv,
  c: Candidate,
  revision: string,
  deadline: number,
  maxFile: number,
  remaining: number,
  onStart: () => Promise<void>,
): Promise<FileOutcome> {
  let res: Response;
  try {
    res = await fetch(resolveUrl(c.hf_repo_id, revision, c.filename), { headers: hfHeaders(env), redirect: 'follow' });
  } catch (err: any) {
    return { status: 'error', error: `fetch failed: ${err.message}`, revision };
  }
  if (res.status === 401 || res.status === 403) {
    await res.body?.cancel();
    return { status: 'gated', error: `HTTP ${res.status}: gated or private repository`, revision };
  }
  if (res.status === 404) {
    await res.body?.cancel();
    return { status: 'missing', error: 'file not found at this revision', revision };
  }
  if (!res.ok || !res.body) {
    await res.body?.cancel();
    return { status: 'error', error: `HTTP ${res.status}`, revision };
  }
  // The registry's recorded size can be wrong (seeded data), so check the real one
  const realSize = Number(res.headers.get('content-length') ?? 0);
  if (realSize > maxFile) {
    await res.body.cancel();
    return { status: 'too_large', error: `${(realSize / GB).toFixed(1)} GB, over the per-file limit`, revision, bytes: undefined };
  }
  if (realSize > remaining) {
    await res.body.cancel();
    return { status: 'deferred', revision }; // left for the next run
  }
  await onStart();

  const h3 = sha3_256.create();
  // Both hashes in JavaScript: Workers' native DigestStream measured slower
  // in production (per-chunk write overhead), and there is no native SHA3.
  const h2 = sha256.create();
  const scanner = new FileScanner(c.filename, c.size);
  const reader = res.body.getReader();
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      h3.update(value);
      h2.update(value);
      scanner.feed(value);
      bytes += value.length;
      if (Date.now() > deadline) {
        await reader.cancel();
        return { status: 'error', error: 'run time budget exceeded mid-file', revision };
      }
    }
  } catch (err: any) {
    return { status: 'error', error: `download interrupted: ${err.message}`, revision };
  }
  const sha2Hex = toHex(h2.digest());
  const scan = await scanner.finish();
  // A size different from the registry's record is a registry discrepancy
  // (reported, and visible as hf_match=false), not a property of the file.
  if (c.size && bytes !== c.size) scan.findings.push(`size is ${bytes} bytes; registry recorded ${c.size}`);
  return {
    status: 'done', revision, sha3: toHex(h3.digest()), sha2: sha2Hex, bytes,
    format: scan.format, scanStatus: scan.status, findings: scan.findings,
  };
}

function recordStmt(db: D1Database, c: Candidate, o: FileOutcome, countAttempt = true): D1PreparedStatement {
  const hfSha = HEX64.test(c.hash) ? c.hash : null;
  const hfMatch = hfSha && o.sha2 ? (hfSha === o.sha2 ? 1 : 0) : null;
  return db
    .prepare(
      `INSERT INTO file_verifications
         (file_id, version_id, revision, status, attempts, error, sha3_256, sha256, size_bytes, hf_sha256, hf_match,
          format, scan_status, scan_findings, verified_at)
       VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
       ON CONFLICT(file_id) DO UPDATE SET
         revision = excluded.revision, status = excluded.status,
         attempts = file_verifications.attempts + ${countAttempt ? 1 : 0},
         error = excluded.error, sha3_256 = excluded.sha3_256, sha256 = excluded.sha256,
         size_bytes = excluded.size_bytes, hf_sha256 = COALESCE(file_verifications.hf_sha256, excluded.hf_sha256),
         -- compare with the Hugging Face hash first recorded for this file
         -- (model_files holds our SHA3-256 once a version is finalized)
         hf_match = CASE
           WHEN COALESCE(file_verifications.hf_sha256, excluded.hf_sha256) IS NULL OR excluded.sha256 IS NULL THEN NULL
           WHEN COALESCE(file_verifications.hf_sha256, excluded.hf_sha256) = excluded.sha256 THEN 1 ELSE 0 END,
         format = excluded.format, scan_status = excluded.scan_status,
         scan_findings = excluded.scan_findings, verified_at = excluded.verified_at`,
    )
    .bind(
      c.file_id, c.version_id, o.revision ?? null, o.status, o.error ?? null, o.sha3 ?? null, o.sha2 ?? null,
      o.bytes ?? null, hfSha, hfMatch, o.format ?? null, o.scanStatus ?? null,
      o.findings ? JSON.stringify(o.findings) : null,
    );
}

/** Finalize versions whose files all have a terminal verification result. */
async function finalizeVersions(db: D1Database, limit: number): Promise<number> {
  const signer = await getPlatformSigner(db);
  if (!signer) return 0;

  const ready = await db
    .prepare(
      `SELECT mv.id AS version_id, mv.version, m.id AS model_id, m.slug, m.hf_repo_id
       FROM model_versions mv JOIN models m ON m.id = mv.model_id
       WHERE mv.id IN (SELECT version_id FROM file_verifications)
         -- no record yet, or a file hashed after the latest record
         -- (e.g. a gated file that became accessible)
         AND NOT EXISTS (
           SELECT 1 FROM verification_records r WHERE r.version_id = mv.id AND r.kind = 'files_v1'
             AND r.created_at >= COALESCE(
               (SELECT MAX(verified_at) FROM file_verifications WHERE version_id = mv.id AND status = 'done'), '')
         )
         AND NOT EXISTS (
           SELECT 1 FROM model_files f LEFT JOIN file_verifications fv ON fv.file_id = f.id
           WHERE f.version_id = mv.id
             AND (fv.file_id IS NULL OR (fv.status = 'error' AND fv.attempts < ?))
         )
       LIMIT ?`,
    )
    .bind(MAX_ATTEMPTS, limit)
    .all<{ version_id: number; version: string; model_id: number; slug: string; hf_repo_id: string }>();

  let finalized = 0;
  for (const v of ready.results ?? []) {
    const files = await db
      .prepare(
        `SELECT f.id, f.filename, f.size, f.sha3_256_hash, fv.status, fv.error, fv.revision, fv.sha3_256, fv.sha256,
                fv.size_bytes, fv.hf_sha256, fv.hf_match, fv.format, fv.scan_status, fv.scan_findings
         FROM model_files f JOIN file_verifications fv ON fv.file_id = f.id
         WHERE f.version_id = ? ORDER BY f.filename`,
      )
      .bind(v.version_id)
      .all<any>();
    const rows = files.results ?? [];
    if (rows.length === 0) continue;

    // The registry signature now covers the computed SHA3-256 where we have it
    const signedFiles = rows.map((r) => ({
      filename: r.filename,
      sha3_256_hash: r.status === 'done' ? r.sha3_256 : r.sha3_256_hash,
      size: r.status === 'done' ? r.size_bytes : r.size,
    }));
    const registrySig = signer.signModel(v.slug, v.version, signedFiles);

    let scan: ScanStatus = 'not_applicable';
    let customCode = false;
    const summary = { files: rows.length, verified: 0, unverified: 0, gated: 0, too_large: 0, hf_mismatches: 0, unsafe: 0, suspicious: 0 };
    const recordFiles = rows.map((r) => {
      const findings: string[] = r.scan_findings ? JSON.parse(r.scan_findings) : [];
      if (r.status === 'done') summary.verified++;
      else {
        summary.unverified++;
        if (r.status === 'gated') summary.gated++;
        if (r.status === 'too_large') summary.too_large++;
        scan = worstStatus(scan, 'not_scanned'); // a file we could not read was not scanned
      }
      if (r.hf_match === 0) summary.hf_mismatches++;
      if (r.scan_status === 'unsafe') summary.unsafe++;
      if (r.scan_status === 'suspicious') summary.suspicious++;
      if (r.scan_status) scan = worstStatus(scan, r.scan_status);
      if (findings.some((f) => f.includes('trust_remote_code'))) customCode = true;
      return {
        filename: r.filename,
        status: r.status,
        size: r.size_bytes ?? r.size,
        sha3_256: r.sha3_256,
        sha256: r.sha256,
        hf_reported_sha256: r.hf_sha256,
        hf_match: r.hf_match === null ? null : r.hf_match === 1,
        format: r.format,
        scan_status: r.scan_status,
        findings,
        error: r.status === 'done' ? null : r.error,
      };
    });
    const revisions = [...new Set(rows.map((r) => r.revision).filter(Boolean))];
    const record = {
      type: 'quantamrkt.files_verified',
      record_version: 1,
      slug: v.slug,
      model_version: v.version,
      source: { platform: 'huggingface', repo: v.hf_repo_id, revisions },
      scanner: SCANNER_VERSION,
      verified_at: new Date().toISOString(),
      registry_message_hash: registrySig.message_hash,
      summary: { ...summary, scan_status: scan, custom_code: customCode },
      files: recordFiles,
    };
    const recordJson = JSON.stringify(record);
    const digest = sha3_256(new TextEncoder().encode(recordJson));
    const recordHash = toHex(digest);
    const recordSig = signer.signBlockHash(recordHash); // ML-DSA-87 over the 32-byte digest

    const stmts: D1PreparedStatement[] = rows
      .filter((r) => r.status === 'done')
      .map((r) => db.prepare('UPDATE model_files SET sha3_256_hash = ?, size = ? WHERE id = ?').bind(r.sha3_256, r.size_bytes, r.id));
    stmts.push(
      db
        .prepare(`UPDATE signatures SET attestation_type = 'pqc_registry_superseded' WHERE version_id = ? AND attestation_type = 'pqc_registry'`)
        .bind(v.version_id),
      db
        .prepare(
          `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
           VALUES (?, ?, ?, ?, ?, datetime('now'), ?, ?)`,
        )
        .bind(v.version_id, registrySig.signer_did, registrySig.algorithm, registrySig.signature_hex,
          registrySig.attestation_type, registrySig.message_hash, registrySig.public_key_hex),
      db
        .prepare(
          `INSERT INTO verification_records (version_id, kind, record_json, message_hash, signature_hex, public_key_hex, key_id, created_at)
           VALUES (?, 'files_v1', ?, ?, ?, ?, ?, datetime('now'))`,
        )
        .bind(v.version_id, recordJson, recordHash, recordSig, signer.publicKeyHex, signer.keyId),
      db.prepare('DELETE FROM verification_requests WHERE model_id = ?').bind(v.model_id),
    );
    await db.batch(stmts);

    await appendLogEntry(db, {
      action: 'model:files_verified',
      actor_did: 'did:web:quantamrkt.com:chain:authority',
      target_type: 'model',
      target_id: v.slug,
      metadata: {
        record_message_hash: recordHash,
        registry_message_hash: registrySig.message_hash,
        ...summary,
        scan_status: scan,
        custom_code: customCode,
      },
    });
    finalized++;
  }
  return finalized;
}

export async function runFileVerification(env: FileVerifyEnv): Promise<FileVerifyResult> {
  const db = env.DB;
  const started = Date.now();
  const result: FileVerifyResult = { files_checked: 0, bytes: 0, by_status: {}, versions_finalized: 0 };

  if (!(await acquireLock(db, WALL_BUDGET_MS + 60_000))) {
    return { ...result, skipped: 'another verification run is in progress' };
  }
  try {
    const topModels = Number(env.VERIFY_TOP_MODELS ?? 300);
    const maxFile = Number(env.VERIFY_MAX_FILE_GB ?? 1.5) * GB;
    const byteBudget = Number(env.VERIFY_BYTES_PER_RUN_GB ?? 2) * GB;
    const deadline = started + WALL_BUDGET_MS;

    // Finalize first: a run that was cut short (time or CPU limit) leaves
    // versions whose files are all checked but no record written.
    result.versions_finalized = await finalizeVersions(db, 25);

    const candidates = await pickCandidates(db, topModels);
    const revisions = new Map<string, string | null>();

    for (const c of candidates) {
      if (Date.now() > deadline - 30_000) break;
      if (c.size > maxFile) {
        await recordStmt(db, c, { status: 'too_large', error: `larger than the ${env.VERIFY_MAX_FILE_GB ?? 1.5} GB per-file limit` }).run();
        result.by_status.too_large = (result.by_status.too_large ?? 0) + 1;
        continue;
      }
      // Stop before a file that would exceed the byte budget, unless nothing
      // has been hashed yet (so one big file per run still makes progress)
      if (result.bytes > 0 && result.bytes + c.size > byteBudget) break;

      if (!revisions.has(c.hf_repo_id)) {
        try {
          const r = await fetch(`https://huggingface.co/api/models/${c.hf_repo_id}/revision/main`, { headers: hfHeaders(env) });
          revisions.set(c.hf_repo_id, r.ok ? ((await r.json()) as any).sha ?? null : null);
        } catch {
          revisions.set(c.hf_repo_id, null);
        }
      }
      const revision = revisions.get(c.hf_repo_id);
      // The attempt is recorded when hashing starts: if the run is killed
      // mid-file (CPU or time limit), the row stays as an error and the file
      // is retried at most MAX_ATTEMPTS times instead of blocking every run.
      let hashingStarted = false;
      const markStarted = async () => {
        hashingStarted = true;
        await recordStmt(db, c, {
          status: 'error', revision: revision ?? undefined,
          error: 'run was cut short while hashing this file (CPU or time limit)',
        }).run();
      };
      const remaining = result.bytes > 0 ? byteBudget - result.bytes : maxFile;
      const outcome: FileOutcome = revision
        ? await hashFile(env, c, revision, deadline, maxFile, remaining, markStarted)
        : { status: 'error', error: 'could not resolve the repository revision' };
      if (outcome.status === 'deferred') break;

      // the attempt was already counted when hashing started
      await recordStmt(db, c, outcome, !hashingStarted).run();
      result.files_checked++;
      result.bytes += outcome.bytes ?? 0;
      result.by_status[outcome.status] = (result.by_status[outcome.status] ?? 0) + 1;
    }

    result.versions_finalized += await finalizeVersions(db, 25);
  } catch (err: any) {
    result.error = err.message;
  } finally {
    await releaseLock(db);
  }
  return result;
}

/** Ask for a model to be verified on the next runs. */
export async function requestVerification(db: D1Database, modelId: number): Promise<void> {
  await db
    .prepare(`INSERT OR IGNORE INTO verification_requests (model_id, requested_at) VALUES (?, datetime('now'))`)
    .bind(modelId)
    .run();
}
