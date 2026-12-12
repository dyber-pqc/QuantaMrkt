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
// Budgets (per run): VERIFY_BYTES_PER_RUN_GB (default 3) and a wall-clock
// budget of 4.5 minutes. Hashing in JavaScript measured 30-100 CPU-seconds
// per GB on Cloudflare (it varies by machine) and a run is killed at 300 s
// of CPU, so a run hashes up to about 3 GB, less on a slow machine. Files up to VERIFY_WHOLE_FILE_MB
// (default 256) are hashed in one pass; larger ones, up to
// VERIFY_MAX_FILE_GB (default 50), are hashed across runs: the hash state is
// saved to D1 every VERIFY_CHECKPOINT_MB (default 256) and the next run
// continues the download from there with an HTTP Range request (see
// hash-state.ts). Gated repos need HF_TOKEN.

import { sha3_256 } from '@noble/hashes/sha3.js';
import { createDualHasher, type DualHasher } from './hash-state';
import { FileScanner, SCANNER_VERSION, worstStatus, type ScanStatus } from './model-scan';
import { getPlatformSigner, toHex } from './pqc-signer';
import { appendLogEntry } from './transparency';
import { resyncFileLists, type ResyncResult } from './file-resync';
import { resyncToolVersions, type ToolResyncResult } from './tool-resync';

export interface FileVerifyEnv {
  DB: D1Database;
  HF_TOKEN?: string;
  VERIFY_TOP_MODELS?: string;
  VERIFY_MAX_FILE_GB?: string;
  VERIFY_BYTES_PER_RUN_GB?: string;
  VERIFY_WHOLE_FILE_MB?: string; // files up to this size are hashed in one pass
  VERIFY_CHECKPOINT_MB?: string; // large files save their hash state this often
}

const GB = 1024 ** 3;
// A run's CPU time can't exceed its wall time, so a wall budget under the
// 300 s CPU limit means a run is never killed for CPU, and it ends before
// the next run starts 5 minutes later. The rest covers the final finalize.
const WALL_BUDGET_MS = 270 * 1000;
const MAX_FILES_PER_RUN = 120;
const MAX_ATTEMPTS = 3;
const LOCK_KEY = 'file_verify_lock';
// The run renews its lease about every LEASE_RENEW_MS while it works.
const LEASE_MS = 3 * 60 * 1000;
const LEASE_RENEW_MS = 45 * 1000;
const MB = 1024 ** 2;
// Date.now() in a Worker only advances when the Worker does I/O, and reading
// a download that is already buffered doesn't count: on a slow machine the
// clock lagged the real time by up to a whole checkpoint (~100 s), so a run
// overshot its deadline. A tiny D1 query every CLOCK_TICK bytes keeps the
// clock current for the deadline and the lease.
const CLOCK_TICK = 32 * MB;
// Smallest slice of a large file worth starting in a run; also covers the
// scanner's prefix (64 MB of pickle, 32 MB of safetensors header).
const MIN_SEGMENT = 128 * MB;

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
  // existing verification row, for files hashed across runs
  fv_status: string | null;
  fv_revision: string | null;
  resume_offset: number | null;
  resume_state: string | null;
  total_size: number | null;
  format: string | null;
  scan_status: string | null;
  scan_findings: string | null;
}

export interface FileVerifyResult {
  files_checked: number;
  bytes: number;
  by_status: Record<string, number>;
  versions_finalized: number;
  file_lists?: ResyncResult;
  tool_versions?: ToolResyncResult;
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

/**
 * Single-runner lease so overlapping cron runs don't hash the same files.
 * The lease is short and the run renews it while working, so a run killed
 * for CPU (which cannot release it) blocks the next run for minutes at most,
 * not for the whole wall-clock budget. The stored value is
 * "<expiry ISO>|<run id>"; ISO strings sort by time, so `value < now` works.
 */
export class Lease {
  lost = false;
  private readonly id = crypto.randomUUID();
  private renewedAt = 0;

  constructor(private readonly db: D1Database, private readonly ms = LEASE_MS) {}

  private value(): string {
    return `${new Date(Date.now() + this.ms).toISOString()}|${this.id}`;
  }

  async acquire(): Promise<boolean> {
    await this.db
      .prepare(`INSERT OR IGNORE INTO platform_config (key, value, updated_at) VALUES (?, '1970-01-01T00:00:00.000Z', datetime('now'))`)
      .bind(LOCK_KEY)
      .run();
    const res = await this.db
      .prepare(`UPDATE platform_config SET value = ?, updated_at = datetime('now') WHERE key = ? AND value < ?`)
      .bind(this.value(), LOCK_KEY, new Date().toISOString())
      .run();
    const ok = (res.meta?.changes ?? 0) === 1;
    if (ok) this.renewedAt = Date.now();
    return ok;
  }

  /** Extend the lease if it is due; false once it has been lost. */
  async renew(force = false): Promise<boolean> {
    if (this.lost) return false;
    if (!force && Date.now() - this.renewedAt < LEASE_RENEW_MS) return true;
    const res = await this.db
      .prepare(`UPDATE platform_config SET value = ?, updated_at = datetime('now') WHERE key = ? AND value LIKE ?`)
      .bind(this.value(), LOCK_KEY, `%|${this.id}`)
      .run();
    if ((res.meta?.changes ?? 0) === 1) this.renewedAt = Date.now();
    else this.lost = true; // expired and taken by another run: stop work
    return !this.lost;
  }

  async release(): Promise<void> {
    await this.db
      .prepare(`UPDATE platform_config SET value = '1970-01-01T00:00:00.000Z' WHERE key = ? AND value LIKE ?`)
      .bind(LOCK_KEY, `%|${this.id}`)
      .run();
  }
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
              t.slug, t.hf_repo_id, fv.attempts, fv.status AS fv_status, fv.revision AS fv_revision,
              fv.resume_offset, fv.resume_state, fv.total_size, fv.format, fv.scan_status, fv.scan_findings
       FROM targets t
       JOIN model_files f ON f.version_id = t.version_id
       LEFT JOIN file_verifications fv ON fv.file_id = f.id
       WHERE fv.file_id IS NULL
          OR (fv.status = 'error' AND fv.attempts < ? AND fv.verified_at < datetime('now', '-1 hour'))
          OR (fv.status = 'gated' AND fv.verified_at < datetime('now', '-1 day'))
          OR (fv.status = 'partial' AND fv.attempts < ?)
       -- requested models first; then files already in progress
       ORDER BY t.requested_at IS NULL, t.requested_at, COALESCE(fv.status = 'partial', 0) DESC,
                t.downloads DESC, t.model_id, f.size
       LIMIT ?`,
    )
    .bind(topModels, MAX_ATTEMPTS, MAX_ATTEMPTS, MAX_FILES_PER_RUN)
    .all<Candidate>();
  return rows.results ?? [];
}

interface FileOutcome {
  status: 'done' | 'error' | 'too_large' | 'gated' | 'missing' | 'deferred' | 'partial';
  error?: string;
  revision?: string;
  sha3?: string;
  sha2?: string;
  bytes?: number; // file size (done)
  progressBytes?: number; // bytes hashed in this run, when not `bytes`
  format?: string;
  scanStatus?: ScanStatus;
  findings?: string[];
}

/** Throws unless the response is the 206 slice [start, ...] of a file of `total` bytes. */
function checkRange(res: Response, start: number, total: number | null): number {
  if (res.status !== 206) throw new Error(`expected a partial response (206), got HTTP ${res.status}`);
  const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(res.headers.get('content-range') ?? '');
  if (!m || Number(m[1]) !== start) throw new Error(`unexpected Content-Range: ${res.headers.get('content-range')}`);
  if (total !== null && Number(m[3]) !== total) throw new Error(`file size changed: ${m[3]} bytes, was ${total}`);
  return Number(m[3]);
}

async function verifyFile(
  env: FileVerifyEnv,
  db: D1Database,
  c: Candidate,
  revision: string,
  deadline: number,
  limits: { maxFile: number; wholeFile: number; checkpoint: number },
  remaining: number,
  onStart: () => Promise<void>,
  lease: Lease,
): Promise<FileOutcome> {
  const url = resolveUrl(c.hf_repo_id, revision, c.filename);
  let sinceTick = 0;
  const tick = async (n: number) => {
    sinceTick += n;
    if (sinceTick < CLOCK_TICK) return;
    sinceTick = 0;
    await db.prepare('SELECT 1').first();
  };
  const resuming = c.fv_status === 'partial' && !!c.resume_state && (c.resume_offset ?? 0) > 0;
  const offset = resuming ? c.resume_offset! : 0;
  const headers = hfHeaders(env);
  if (offset > 0) headers.Range = `bytes=${offset}-`;

  let res: Response;
  try {
    res = await fetch(url, { headers, redirect: 'follow' });
  } catch (err: any) {
    return { status: resuming ? 'partial' : 'error', error: `fetch failed: ${err.message}`, revision };
  }
  if (res.status === 401 || res.status === 403) {
    await res.body?.cancel();
    return { status: 'gated', error: `HTTP ${res.status}: gated or private repository`, revision };
  }
  if (res.status === 404) {
    await res.body?.cancel();
    return { status: 'missing', error: 'file not found at this revision', revision };
  }
  let total: number;
  try {
    if (!res.body || (offset === 0 && !res.ok)) throw new Error(`HTTP ${res.status}`);
    total = offset > 0 ? checkRange(res, offset, c.total_size) : Number(res.headers.get('content-length') ?? 0);
  } catch (err: any) {
    await res.body?.cancel();
    // a resumed file keeps its saved state; the attempt is counted
    return { status: resuming ? 'partial' : 'error', error: err.message, revision };
  }

  // The registry's recorded size can be wrong (seeded data), so check the real one
  if (offset === 0 && total > limits.maxFile) {
    await res.body!.cancel();
    return { status: 'too_large', error: `${(total / GB).toFixed(1)} GB, over the ${(limits.maxFile / GB).toFixed(0)} GB per-file limit`, revision };
  }

  // Small files: one pass, hash and scan together
  if (offset === 0 && total <= limits.wholeFile) {
    if (total > remaining) {
      await res.body!.cancel();
      return { status: 'deferred', revision }; // left for the next run
    }
    await onStart();
    const hasher = createDualHasher();
    const scanner = new FileScanner(c.filename, c.size);
    const reader = res.body!.getReader();
    let bytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        hasher.update(value);
        scanner.feed(value);
        bytes += value.length;
        await tick(value.length);
        if (Date.now() > deadline || !(await lease.renew())) {
          await reader.cancel();
          return { status: 'error', error: lease.lost ? 'run lost its lease mid-file' : 'run time budget exceeded mid-file', revision };
        }
      }
    } catch (err: any) {
      return { status: 'error', error: `download interrupted: ${err.message}`, revision };
    }
    const { sha3, sha2 } = hasher.digest();
    const scan = await scanner.finish();
    // A size different from the registry's record is a registry discrepancy
    // (reported, and visible as hf_match=false), not a property of the file.
    if (c.size && bytes !== c.size) scan.findings.push(`size is ${bytes} bytes; registry recorded ${c.size}`);
    return { status: 'done', revision, sha3, sha2, bytes, format: scan.format, scanStatus: scan.status, findings: scan.findings };
  }

  // Large files: hash from `offset` as far as this run's budget allows,
  // saving the hash state every `checkpoint` bytes. A run killed for CPU
  // loses at most one checkpoint interval; the next run resumes.
  if (remaining < MIN_SEGMENT) {
    await res.body!.cancel();
    return { status: 'deferred', revision };
  }
  let hasher: DualHasher;
  try {
    hasher = createDualHasher(resuming ? c.resume_state : null);
  } catch (err: any) {
    await res.body!.cancel();
    return { status: 'error', error: err.message, revision };
  }
  await onStart();

  // Scan once, from the start of the file (the first segment)
  let scan: { format: string; status: ScanStatus; findings: string[] } | null = resuming
    ? { format: c.format ?? 'unknown', status: (c.scan_status as ScanStatus) ?? 'not_scanned', findings: c.scan_findings ? JSON.parse(c.scan_findings) : [] }
    : null;
  const scanner = resuming ? null : new FileScanner(c.filename, c.size, { totalSize: total });
  const readRange = async (start: number, end: number): Promise<Uint8Array> => {
    const r = await fetch(url, { headers: { ...hfHeaders(env), Range: `bytes=${start}-${end}` }, redirect: 'follow' });
    try {
      checkRange(r, start, total);
    } catch (err) {
      await r.body?.cancel();
      throw err;
    }
    return new Uint8Array(await r.arrayBuffer());
  };
  const finishScan = async () => {
    if (scan || !scanner) return;
    const s = await scanner.finish(readRange);
    scan = { format: s.format, status: s.status, findings: s.findings };
  };

  let pos = offset;
  let saved = offset;
  const target = Math.min(total, offset + remaining);
  const checkpoint = async (note: string | null) => {
    if (pos === saved && note === null) return;
    await finishScan();
    await db
      .prepare(
        `UPDATE file_verifications SET status = 'partial', revision = ?,
           attempts = CASE WHEN ? > COALESCE(resume_offset, 0) THEN 0 ELSE attempts END, error = ?,
           resume_offset = ?, resume_state = ?, total_size = ?, size_bytes = ?,
           format = ?, scan_status = ?, scan_findings = ?, verified_at = datetime('now')
         WHERE file_id = ?`,
      )
      .bind(revision, pos, note, pos, hasher.save(), total, pos, scan!.format, scan!.status, JSON.stringify(scan!.findings), c.file_id)
      .run();
    saved = pos;
  };

  const reader = res.body!.getReader();
  let interrupted: string | null = null;
  try {
    while (pos < target) {
      const { done, value } = await reader.read();
      if (done) {
        if (pos < total) interrupted = `download ended early at byte ${pos} of ${total}`;
        break;
      }
      // hash exactly up to the target, so the saved state matches `pos`
      const take = value.length <= target - pos ? value : value.subarray(0, target - pos);
      if (take.length === 0) break;
      hasher.update(take);
      if (scanner) scanner.feed(take);
      pos += take.length;
      if (scanner && pos >= MIN_SEGMENT) await finishScan(); // the prefix is enough
      if (pos - saved >= limits.checkpoint) await checkpoint(null);
      await tick(take.length);
      if (Date.now() > deadline || !(await lease.renew())) break;
    }
  } catch (err: any) {
    interrupted = `download interrupted: ${err.message}`;
  }
  if (pos < total || interrupted) await reader.cancel().catch(() => {});

  if (pos === total && !interrupted) {
    await finishScan();
    const { sha3, sha2 } = hasher.digest();
    const findings = [...scan!.findings];
    if (c.size && total !== c.size) findings.push(`size is ${total} bytes; registry recorded ${c.size}`);
    return {
      status: 'done', revision, sha3, sha2, bytes: total, progressBytes: pos - offset,
      format: scan!.format, scanStatus: scan!.status, findings,
    };
  }
  await checkpoint(interrupted);
  return { status: 'partial', revision, error: interrupted ?? undefined, progressBytes: pos - offset };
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
         scan_findings = excluded.scan_findings, verified_at = excluded.verified_at,
         resume_offset = NULL, resume_state = NULL`,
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
             AND (fv.file_id IS NULL OR (fv.status IN ('error', 'partial') AND fv.attempts < ?))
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

  const lease = new Lease(db);
  if (!(await lease.acquire())) {
    return { ...result, skipped: 'another verification run is in progress' };
  }
  try {
    const topModels = Number(env.VERIFY_TOP_MODELS ?? 300);
    // whole bytes: the hashed prefix of a file must end on an exact offset
    const limits = {
      maxFile: Math.floor(Number(env.VERIFY_MAX_FILE_GB ?? 50) * GB),
      wholeFile: Math.floor(Number(env.VERIFY_WHOLE_FILE_MB ?? 256) * MB),
      checkpoint: Math.floor(Number(env.VERIFY_CHECKPOINT_MB ?? 256) * MB),
    };
    const byteBudget = Math.floor(Number(env.VERIFY_BYTES_PER_RUN_GB ?? 3) * GB);
    const deadline = started + WALL_BUDGET_MS;

    // Finalize first: a run that was cut short (time or CPU limit) leaves
    // versions whose files are all checked but no record written.
    result.versions_finalized = await finalizeVersions(db, 25);

    // Sign a new version for any PQC tool whose committed files changed
    try {
      const tools = await resyncToolVersions(db);
      if (tools.versions_added > 0 || tools.error) result.tool_versions = tools;
    } catch (err: any) {
      result.tool_versions = { checked: 0, versions_added: 0, error: err.message };
    }

    // Refresh queued file lists before choosing files (one HF request each)
    try {
      const resync = await resyncFileLists(db, 30, env.HF_TOKEN);
      if (resync.checked > 0 || resync.error) result.file_lists = resync;
    } catch (err: any) {
      result.file_lists = { checked: 0, versions_added: 0, unchanged: 0, failed: 0, error: err.message };
    }

    if (!(await lease.renew(true))) throw new Error('lost the verification lease');
    const candidates = await pickCandidates(db, topModels);
    const revisions = new Map<string, string | null>();

    for (const c of candidates) {
      if (Date.now() > deadline - 30_000) break;
      if (!(await lease.renew())) break;
      const remaining = byteBudget - result.bytes;
      if (remaining <= 0) break;
      if (c.size > limits.maxFile) {
        await recordStmt(db, c, { status: 'too_large', error: `larger than the ${limits.maxFile / GB} GB per-file limit` }).run();
        result.by_status.too_large = (result.by_status.too_large ?? 0) + 1;
        continue;
      }

      // A file in progress continues at the revision it started at
      let revision: string | null | undefined = c.fv_status === 'partial' ? c.fv_revision : undefined;
      if (!revision) {
        if (!revisions.has(c.hf_repo_id)) {
          try {
            const r = await fetch(`https://huggingface.co/api/models/${c.hf_repo_id}/revision/main`, { headers: hfHeaders(env) });
            revisions.set(c.hf_repo_id, r.ok ? ((await r.json()) as any).sha ?? null : null);
          } catch {
            revisions.set(c.hf_repo_id, null);
          }
        }
        revision = revisions.get(c.hf_repo_id);
      }
      // The attempt is recorded when hashing starts: if the run is killed
      // mid-file (CPU or time limit), the row records it, and the file is
      // retried at most MAX_ATTEMPTS times instead of blocking every run.
      // A file in progress keeps its saved state; checkpoints reset the count.
      let hashingStarted = false;
      const markStarted = async () => {
        hashingStarted = true;
        if (c.fv_status === 'partial') {
          await db
            .prepare(`UPDATE file_verifications SET attempts = attempts + 1, verified_at = datetime('now') WHERE file_id = ?`)
            .bind(c.file_id)
            .run();
        } else {
          await recordStmt(db, c, {
            status: 'error', revision: revision ?? undefined,
            error: 'run was cut short while hashing this file (CPU or time limit)',
          }).run();
        }
      };
      const outcome: FileOutcome = revision
        ? await verifyFile(env, db, c, revision, deadline, limits, remaining, markStarted, lease)
        : { status: 'error', error: 'could not resolve the repository revision' };
      if (outcome.status === 'deferred') break;

      if (outcome.status === 'partial') {
        // state was saved by the checkpoints; a failure before hashing
        // started still counts as an attempt
        if (!hashingStarted) {
          await db
            .prepare(`UPDATE file_verifications SET attempts = attempts + 1, error = ?, verified_at = datetime('now') WHERE file_id = ?`)
            .bind(outcome.error ?? null, c.file_id)
            .run();
        }
      } else {
        // the attempt was already counted when hashing started
        await recordStmt(db, c, outcome, !hashingStarted).run();
      }
      result.files_checked++;
      result.bytes += outcome.progressBytes ?? outcome.bytes ?? 0;
      result.by_status[outcome.status] = (result.by_status[outcome.status] ?? 0) + 1;
    }

    result.versions_finalized += await finalizeVersions(db, 25);
  } catch (err: any) {
    result.error = err.message;
  } finally {
    await lease.release();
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
