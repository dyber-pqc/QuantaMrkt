// Publisher identity tied to Hugging Face namespaces.
//
// A publisher (organization or user) proves it controls ML-DSA-87 keys by
// creating the model repo <namespace>/quantamrkt-publisher containing
// quantamrkt-publisher.json:
//
//   { "quantamrkt_publisher": 1,
//     "namespace": "<namespace>",
//     "ml_dsa_87_public_keys": ["<hex public key>", ...] }
//
// Only members of a namespace can create repos in it, so the file proves
// the keys belong to that namespace. Proofs are re-checked daily; a key that
// disappears from the file is revoked permanently (publish a new key to
// replace it). Publisher attestations on a model are accepted only from an
// active key of the namespace that owns the model.

import { fromHex, keyFingerprint } from './pqc-signer';
import { appendLogEntry } from './transparency';

export const PROOF_REPO = 'quantamrkt-publisher';
export const PROOF_FILE = 'quantamrkt-publisher.json';
const NAMESPACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const MAX_KEYS = 10;

export function publisherDid(namespace: string): string {
  return `did:web:quantamrkt.com:publisher:${namespace.toLowerCase()}`;
}

export interface PublisherCheck {
  ok: boolean;
  namespace: string;
  status: 'verified' | 'failed';
  active_keys: string[]; // fingerprints
  added: string[];
  revoked: string[];
  error?: string;
}

async function fail(db: D1Database, namespace: string, error: string): Promise<PublisherCheck> {
  await db
    .prepare(
      `INSERT INTO publishers (org, proof_repo, status, last_checked_at, last_error)
       VALUES (?, ?, 'failed', datetime('now'), ?)
       ON CONFLICT(org) DO UPDATE SET last_checked_at = datetime('now'), last_error = excluded.last_error,
         status = CASE WHEN publishers.status = 'verified' AND ? THEN 'verified' ELSE 'failed' END`,
    )
    // A transient error (network, HF outage) keeps an already verified publisher verified
    .bind(namespace, `${namespace}/${PROOF_REPO}`, error, error.startsWith('transient:') ? 1 : 0)
    .run();
  return { ok: false, namespace, status: 'failed', active_keys: [], added: [], revoked: [], error };
}

export async function verifyPublisher(db: D1Database, rawNamespace: string, hfToken?: string): Promise<PublisherCheck> {
  const namespace = rawNamespace.trim();
  if (!NAMESPACE_RE.test(namespace)) {
    return { ok: false, namespace, status: 'failed', active_keys: [], added: [], revoked: [], error: 'invalid namespace' };
  }
  const headers: Record<string, string> = { 'User-Agent': 'QuantaMrkt-Publisher-Check/1.0' };
  if (hfToken) headers.Authorization = `Bearer ${hfToken}`;

  let info: any;
  try {
    const r = await fetch(`https://huggingface.co/api/models/${namespace}/${PROOF_REPO}`, { headers });
    if (r.status === 404 || r.status === 401) return fail(db, namespace, `repository ${namespace}/${PROOF_REPO} not found (it must be public)`);
    if (!r.ok) return fail(db, namespace, `transient: Hugging Face HTTP ${r.status}`);
    info = await r.json();
  } catch (err: any) {
    return fail(db, namespace, `transient: ${err.message}`);
  }
  const author = String(info?.author ?? '');
  if (author.toLowerCase() !== namespace.toLowerCase() || String(info?.id ?? '').toLowerCase() !== `${namespace}/${PROOF_REPO}`.toLowerCase()) {
    return fail(db, namespace, 'proof repository is not owned by this namespace');
  }
  const canonical = author; // Hugging Face's own casing
  const revision = String(info?.sha ?? 'main');

  let proof: any;
  try {
    const r = await fetch(`https://huggingface.co/${canonical}/${PROOF_REPO}/resolve/${revision}/${PROOF_FILE}`, { headers });
    if (r.status === 404) return fail(db, canonical, `${PROOF_FILE} not found in the proof repository`);
    if (!r.ok) return fail(db, canonical, `transient: Hugging Face HTTP ${r.status}`);
    proof = JSON.parse(await r.text());
  } catch (err: any) {
    return fail(db, canonical, `${PROOF_FILE} is not valid JSON (${err.message})`);
  }
  if (proof?.quantamrkt_publisher !== 1) return fail(db, canonical, 'quantamrkt_publisher must be 1');
  if (String(proof?.namespace ?? '').toLowerCase() !== canonical.toLowerCase()) {
    return fail(db, canonical, 'namespace in the proof file does not match the repository owner');
  }
  const keys: unknown = proof?.ml_dsa_87_public_keys;
  if (!Array.isArray(keys) || keys.length === 0 || keys.length > MAX_KEYS) {
    return fail(db, canonical, `ml_dsa_87_public_keys must list 1-${MAX_KEYS} keys`);
  }
  const listed: string[] = [];
  for (const k of keys) {
    const hexKey = String(k).trim().toLowerCase();
    try {
      if (fromHex(hexKey).length !== 2592) throw new Error();
    } catch {
      return fail(db, canonical, 'every key must be a 2,592-byte ML-DSA-87 public key in hex');
    }
    listed.push(hexKey);
  }

  const existing = await db
    .prepare(`SELECT public_key_hex, revoked_at FROM publisher_keys WHERE org = ?`)
    .bind(canonical)
    .all<{ public_key_hex: string; revoked_at: string | null }>();
  const known = new Map((existing.results ?? []).map((r) => [r.public_key_hex, r.revoked_at]));
  const added = listed.filter((k) => !known.has(k));
  const revoked = [...known.entries()].filter(([k, rev]) => rev === null && !listed.includes(k)).map(([k]) => k);

  const stmts: D1PreparedStatement[] = [
    db
      .prepare(
        `INSERT INTO publishers (org, proof_repo, proof_revision, status, verified_at, last_checked_at, last_error)
         VALUES (?, ?, ?, 'verified', datetime('now'), datetime('now'), NULL)
         ON CONFLICT(org) DO UPDATE SET proof_revision = excluded.proof_revision, status = 'verified',
           verified_at = COALESCE(publishers.verified_at, excluded.verified_at), last_checked_at = datetime('now'),
           last_error = NULL`,
      )
      .bind(canonical, `${canonical}/${PROOF_REPO}`, revision),
    ...added.map((k) =>
      db
        .prepare(`INSERT INTO publisher_keys (org, public_key_hex, fingerprint, added_at) VALUES (?, ?, ?, datetime('now'))`)
        .bind(canonical, k, keyFingerprint(k)),
    ),
    ...revoked.map((k) =>
      db.prepare(`UPDATE publisher_keys SET revoked_at = datetime('now') WHERE org = ? AND public_key_hex = ?`).bind(canonical, k),
    ),
  ];
  await db.batch(stmts);

  if (added.length || revoked.length) {
    await appendLogEntry(db, {
      action: 'publisher:keys_updated',
      actor_did: 'did:web:quantamrkt.com:chain:authority',
      target_type: 'publisher',
      target_id: canonical,
      metadata: {
        proof_repo: `${canonical}/${PROOF_REPO}`,
        proof_revision: revision,
        added: added.map(keyFingerprint),
        revoked: revoked.map(keyFingerprint),
      },
    });
  }

  const active = listed.filter((k) => known.get(k) === undefined || known.get(k) === null);
  return {
    ok: true,
    namespace: canonical,
    status: 'verified',
    active_keys: active.map(keyFingerprint),
    added: added.map(keyFingerprint),
    revoked: revoked.map(keyFingerprint),
  };
}

/** Re-check publishers whose proof is older than a day. */
export async function recheckPublishers(db: D1Database, limit: number, hfToken?: string): Promise<number> {
  const due = await db
    .prepare(
      `SELECT org FROM publishers WHERE status = 'verified' AND last_checked_at < datetime('now', '-1 day')
       ORDER BY last_checked_at LIMIT ?`,
    )
    .bind(limit)
    .all<{ org: string }>();
  let n = 0;
  for (const p of due.results ?? []) {
    await verifyPublisher(db, p.org, hfToken);
    n++;
  }
  return n;
}

/** Active key of a verified publisher, or null. */
export async function activePublisherKey(
  db: D1Database,
  namespace: string,
  publicKeyHex: string,
): Promise<{ org: string; fingerprint: string } | null> {
  return db
    .prepare(
      `SELECT k.org, k.fingerprint FROM publisher_keys k JOIN publishers p ON p.org = k.org
       WHERE k.org = ? AND k.public_key_hex = ? AND k.revoked_at IS NULL AND p.status = 'verified'`,
    )
    .bind(namespace, publicKeyHex.trim().toLowerCase())
    .first<{ org: string; fingerprint: string }>();
}
