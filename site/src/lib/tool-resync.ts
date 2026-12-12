// Keeps each PQC tool's registry entry in step with its code.
//
// The tools catalog (src/data/tools-catalog.json, built from the repo's
// tools/ directory) records every file's SHA3-256 and size as committed, and
// the commit they come from. When a tool's latest registry version lists
// different files or hashes, a new version is added with the committed list
// and a platform ML-DSA signature. Earlier versions and their signatures stay
// as they are, so the history remains checkable.
//
// Runs at the start of a file verification run (every 5 minutes): with
// nothing to change it costs one D1 query.

import { CATALOG_TOOLS, toolDirFromSourceUrl, type CatalogTool } from './tools';
import { nextVersion } from './file-resync';
import { getPlatformSigner } from './pqc-signer';
import { appendLogEntry } from './transparency';

export interface ToolResyncResult {
  checked: number;
  versions_added: number;
  error?: string;
}

interface Row {
  model_id: number;
  slug: string;
  source_url: string | null;
  version_id: number;
  version: string;
  filename: string | null;
  hash: string | null;
  size: number | null;
}

interface Registered {
  model_id: number;
  slug: string;
  version_id: number;
  version: string;
  files: Map<string, { hash: string; size: number }>;
}

/** True when the registry's list is exactly the committed list. */
export function sameFiles(reg: Map<string, { hash: string; size: number }>, tool: CatalogTool): boolean {
  if (reg.size !== tool.file_hashes.length) return false;
  return tool.file_hashes.every((f) => {
    const r = reg.get(f.path);
    return !!r && r.hash === f.sha3_256 && r.size === f.size;
  });
}

export async function resyncToolVersions(db: D1Database, tools: CatalogTool[] = CATALOG_TOOLS): Promise<ToolResyncResult> {
  const result: ToolResyncResult = { checked: 0, versions_added: 0 };
  const rows = await db
    .prepare(
      `SELECT m.id AS model_id, m.slug, m.source_url, v.id AS version_id, v.version,
              f.filename, f.sha3_256_hash AS hash, f.size
       FROM models m
       JOIN model_versions v ON v.id = (SELECT id FROM model_versions WHERE model_id = m.id ORDER BY created_at DESC, id DESC LIMIT 1)
       LEFT JOIN model_files f ON f.version_id = v.id
       WHERE m.category = 'tool'`,
    )
    .all<Row>();

  const registered = new Map<string, Registered>();
  for (const r of rows.results ?? []) {
    const dir = toolDirFromSourceUrl(r.source_url);
    if (!dir) continue;
    let entry = registered.get(dir);
    if (!entry) {
      entry = { model_id: r.model_id, slug: r.slug, version_id: r.version_id, version: r.version, files: new Map() };
      registered.set(dir, entry);
    }
    if (r.filename) entry.files.set(r.filename, { hash: r.hash ?? '', size: r.size ?? 0 });
  }

  const changed = tools.filter((t) => {
    const reg = registered.get(t.dir);
    if (!reg || t.file_hashes.length === 0) return false;
    result.checked++;
    return !sameFiles(reg.files, t);
  });
  if (changed.length === 0) return result;

  const signer = await getPlatformSigner(db);
  if (!signer) return { ...result, error: 'PQC signer unavailable' };

  const added: { slug: string; version: string; replaces: string; commit: string | null; files: number; changed: string[] }[] = [];
  for (const tool of changed) {
    const reg = registered.get(tool.dir)!;
    const taken = await db
      .prepare(`SELECT version FROM model_versions WHERE model_id = ?`)
      .bind(reg.model_id)
      .all<{ version: string }>();
    const version = nextVersion(reg.version, new Set((taken.results ?? []).map((v) => v.version)));
    const files = tool.file_hashes.map((f) => ({ filename: f.path, hash: f.sha3_256, size: f.size }));
    const totalSize = files.reduce((s, f) => s + f.size, 0);
    const manifestHash = await sha256Hex(`tools/${tool.dir}|${tool.ref ?? ''}|${files.map((f) => `${f.filename}:${f.hash}`).join('|')}`);
    const sig = signer.signModel(reg.slug, version, files.map((f) => ({ filename: f.filename, sha3_256_hash: f.hash, size: f.size })));
    const newVersionId = `(SELECT id FROM model_versions WHERE model_id = ? AND version = ?)`;

    await db.batch([
      db
        .prepare(
          `INSERT INTO model_versions (model_id, version, manifest_hash, file_count, total_size, r2_manifest_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, datetime('now'))`,
        )
        .bind(reg.model_id, version, manifestHash, files.length, totalSize, `manifests/${reg.slug}/${version}.json`),
      db
        .prepare(
          `INSERT INTO model_files (version_id, filename, sha3_256_hash, size)
           SELECT ${newVersionId}, json_extract(j.value, '$.filename'), json_extract(j.value, '$.hash'), json_extract(j.value, '$.size')
           FROM json_each(?) j`,
        )
        .bind(reg.model_id, version, JSON.stringify(files)),
      db
        .prepare(
          `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
           VALUES (${newVersionId}, ?, ?, ?, ?, datetime('now'), ?, ?)`,
        )
        .bind(reg.model_id, version, sig.signer_did, sig.algorithm, sig.signature_hex, sig.attestation_type, sig.message_hash, sig.public_key_hex),
      db.prepare(`UPDATE models SET updated_at = datetime('now') WHERE id = ?`).bind(reg.model_id),
    ]);

    const changedFiles = [
      ...tool.file_hashes.filter((f) => reg.files.get(f.path)?.hash !== f.sha3_256).map((f) => f.path),
      ...[...reg.files.keys()].filter((p) => !tool.file_hashes.some((f) => f.path === p)).map((p) => `${p} (removed)`),
    ];
    added.push({ slug: reg.slug, version, replaces: reg.version, commit: tool.ref, files: files.length, changed: changedFiles });
    result.versions_added++;
  }

  await appendLogEntry(db, {
    action: 'registry:tool_versions_signed',
    actor_did: 'did:web:quantamrkt.com:chain:authority',
    target_type: 'system',
    target_id: 'tool-resync',
    metadata: { source: 'github', count: added.length, versions: added },
  });
  return result;
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
