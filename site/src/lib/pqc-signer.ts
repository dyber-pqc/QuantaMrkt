// Real ML-DSA-87 (FIPS 204) signing for the registry and the block chain.
//
// Keys:
//   public key   platform_config.ml_dsa_87_public_key (published at
//                /.well-known/pqc-public-key)
//   private key  a Worker secret, never stored in D1. Either
//                PQC_SIGNING_SEED: the 32-byte FIPS 204 key-generation seed
//                  (64 hex chars); the key pair is derived from it. Used by
//                  keys made with scripts/rotate-pqc-key.mjs.
//                or PQC_SIGNING_KEY_1 + PQC_SIGNING_KEY_2: a full 4,896-byte
//                  private key split in two, because one secret holds at most
//                  ~5 kB. Used by the original liboqs key, which has no seed.
//                The seed wins when both are set. Secrets are encrypted at
//                rest by Cloudflare and cannot be read back.
//   history      pqc_key_history: every key with its status. Exactly one is
//                active and must equal the published key, or nothing is
//                signed. chain_blocks.signing_key_id records which key
//                signed each block.
// The keypair is the one the original liboqs signing job used, so signatures
// made here verify with the same published key. Compatibility with liboqs was
// checked by verifying existing liboqs signatures with this library.
//
// Rotating the key: see scripts/rotate-pqc-key.mjs. Old signatures keep
// verifying against their retired key; the scheduled run re-signs blocks and
// models with the new key.
//
// Message formats (both hashed with SHA3-256, the 32-byte digest is signed):
//   model/dataset:  Python json.dumps({"files": [...], "slug", "version"},
//                   sort_keys=True), identical to
//                   quantumshield.signing_service.PQCSigningService.sign_model
//   block:          the 32-byte block_hash itself (hex-decoded), no SHA3

import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

export const PLATFORM_DID = 'did:web:quantamrkt.com:chain:authority';
export const PQC_ALGORITHM = 'ML-DSA-87';
export const PQC_ATTESTATION = 'pqc_registry';
/** Hex length of an ML-DSA-87 signature (4,627 bytes). */
export const ML_DSA_87_SIG_HEX_LEN = 4627 * 2;

// ---- hex helpers ----

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('invalid hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---- Python-compatible JSON ----

/** JSON.stringify matching Python's json.dumps(obj, sort_keys=True) with
 *  default separators (", ", ": ") and ensure_ascii=True. */
export function pythonJsonDumps(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    if (!Number.isInteger(value)) throw new Error('floats are not used in signed messages');
    return String(value);
  }
  if (typeof value === 'string') return pythonString(value);
  if (Array.isArray(value)) return '[' + value.map(pythonJsonDumps).join(', ') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value as object).sort();
    return '{' + keys.map((k) => pythonString(k) + ': ' + pythonJsonDumps((value as any)[k])).join(', ') + '}';
  }
  throw new Error(`unsupported type ${typeof value}`);
}

const SHORT_ESCAPES: Record<string, string> = {
  '"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\b': '\\b', '\f': '\\f',
};

function pythonString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const code = s.charCodeAt(i); // UTF-16 code unit: astral chars become surrogate pairs, as in Python
    if (SHORT_ESCAPES[ch]) out += SHORT_ESCAPES[ch];
    else if (code < 0x20 || code > 0x7e) out += '\\u' + code.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}

// ---- canonical messages ----

export interface SignedFile {
  filename: string;
  sha3_256_hash?: string | null;
  hash?: string | null;
  size?: number | null;
}

/** Canonical registry message for a model or dataset version. Files are
 *  sorted by filename so the message does not depend on query order. */
export function canonicalModelMessage(slug: string, version: string, files: SignedFile[]): string {
  const normalized = files
    .map((f) => ({
      filename: f.filename,
      hash: f.sha3_256_hash ?? f.hash ?? '',
      size: Number(f.size ?? 0),
    }))
    .sort((a, b) => (a.filename < b.filename ? -1 : a.filename > b.filename ? 1 : 0));
  return pythonJsonDumps({ slug, files: normalized, version });
}

// ---- platform signer ----

export interface PlatformSigner {
  publicKeyHex: string;
  /** pqc_key_history.id of the key that signs. */
  keyId: number;
  /** Sign a model/dataset version. Throws if self-verification fails. */
  signModel(slug: string, version: string, files: SignedFile[]): ModelSignature;
  /** Sign a block hash (64 hex chars). */
  signBlockHash(blockHashHex: string): string;
}

export interface ModelSignature {
  signer_did: string;
  algorithm: string;
  attestation_type: string;
  signature_hex: string;
  message_hash: string;
  public_key_hex: string;
}

let signingKeyHex: string | undefined;

export interface PqcSignerEnv {
  PQC_SIGNING_SEED?: string;
  PQC_SIGNING_KEY_1?: string;
  PQC_SIGNING_KEY_2?: string;
}

/** Hand the Worker's secrets to the signer. Called by the Worker entry
 *  (src/worker.ts) on every fetch and scheduled event. */
export function configurePqcSigner(env: PqcSignerEnv | undefined): void {
  const seed = env?.PQC_SIGNING_SEED?.trim();
  const a = env?.PQC_SIGNING_KEY_1?.trim();
  const b = env?.PQC_SIGNING_KEY_2?.trim();
  const key = seed ? `seed:${seed}` : a && b ? `key:${a}${b}` : undefined;
  if (key !== signingKeyHex) {
    signingKeyHex = key;
    cached = null;
  }
}

/** Private key bytes from the configured secret. */
function loadSecretKey(configured: string): Uint8Array {
  if (configured.startsWith('seed:')) {
    const seed = fromHex(configured.slice(5));
    if (seed.length !== 32) throw new Error('PQC_SIGNING_SEED must be 32 bytes');
    return ml_dsa87.keygen(seed).secretKey;
  }
  return fromHex(configured.slice(4));
}

let cached: { signer: PlatformSigner; expires: number } | null = null;
const SIGNER_TTL_MS = 10 * 60 * 1000;

/**
 * Build the platform signer from the PQC_SIGNING_KEY_1/_2 secrets and the published
 * public key. Returns null (never a fake signer) when either is missing or
 * the private key does not match the published public key, so callers store
 * no signature rather than a bogus one.
 */
export async function getPlatformSigner(db: D1Database): Promise<PlatformSigner | null> {
  if (cached && cached.expires > Date.now()) return cached.signer;

  const configured = signingKeyHex;
  if (!configured) {
    console.error('pqc-signer: no signing key secret set (PQC_SIGNING_SEED or PQC_SIGNING_KEY_1/_2)');
    return null;
  }
  const row = await db
    .prepare(
      `SELECT h.id, h.public_key_hex,
              (SELECT value FROM platform_config WHERE key = 'ml_dsa_87_public_key') AS published
       FROM pqc_key_history h WHERE h.status = 'active'`,
    )
    .first<{ id: number; public_key_hex: string; published: string | null }>();
  const pkHex = row?.public_key_hex?.trim();
  if (!row || !pkHex) {
    console.error('pqc-signer: no active key in pqc_key_history');
    return null;
  }
  if (pkHex !== row.published?.trim()) {
    console.error('pqc-signer: active key differs from the published key; refusing to sign');
    return null;
  }

  let publicKey: Uint8Array;
  let secretKey: Uint8Array;
  try {
    publicKey = fromHex(pkHex);
    secretKey = loadSecretKey(configured);
  } catch {
    console.error('pqc-signer: signing key secret or public key is malformed');
    return null;
  }

  // The private key must belong to the published public key, otherwise
  // nobody could verify what we sign.
  if (!bytesEqual(ml_dsa87.getPublicKey(secretKey), publicKey)) {
    console.error('pqc-signer: private key does not match published public key; refusing to sign');
    return null;
  }

  const sign = (message: Uint8Array): Uint8Array => {
    const sig = ml_dsa87.sign(message, secretKey);
    if (!ml_dsa87.verify(sig, message, publicKey)) throw new Error('ML-DSA self-verification failed');
    return sig;
  };

  const signer: PlatformSigner = {
    publicKeyHex: toHex(publicKey),
    keyId: row.id,
    signModel(slug, version, files) {
      const digest = sha3_256(new TextEncoder().encode(canonicalModelMessage(slug, version, files)));
      return {
        signer_did: PLATFORM_DID,
        algorithm: PQC_ALGORITHM,
        attestation_type: PQC_ATTESTATION,
        signature_hex: toHex(sign(digest)),
        message_hash: toHex(digest),
        public_key_hex: toHex(publicKey),
      };
    },
    signBlockHash(blockHashHex) {
      return toHex(sign(fromHex(blockHashHex)));
    },
  };

  cached = { signer, expires: Date.now() + SIGNER_TTL_MS };
  return signer;
}

/** Key fingerprint: SHA3-256 of the public key bytes, hex. */
export function keyFingerprint(publicKeyHex: string): string {
  return toHex(sha3_256(fromHex(publicKeyHex.trim())));
}

export interface PqcKey {
  id: number;
  publicKeyHex: string;
  publicKey: Uint8Array;
  status: 'active' | 'retired';
  activatedAt: string;
  retiredAt: string | null;
  retireReason: string | null;
}

/** Every platform key, active first. */
export async function getKeyHistory(db: D1Database): Promise<PqcKey[]> {
  const rows = await db
    .prepare(
      `SELECT id, public_key_hex, status, activated_at, retired_at, retire_reason
       FROM pqc_key_history ORDER BY status = 'active' DESC, id DESC`,
    )
    .all<any>();
  const keys: PqcKey[] = [];
  for (const r of rows.results ?? []) {
    try {
      keys.push({
        id: r.id,
        publicKeyHex: r.public_key_hex,
        publicKey: fromHex(r.public_key_hex.trim()),
        status: r.status,
        activatedAt: r.activated_at,
        retiredAt: r.retired_at,
        retireReason: r.retire_reason,
      });
    } catch {
      // skip malformed rows
    }
  }
  return keys;
}

/** Load just the published public key (for verification). */
export async function getPlatformPublicKey(db: D1Database): Promise<Uint8Array | null> {
  const row = await db
    .prepare(`SELECT value FROM platform_config WHERE key = 'ml_dsa_87_public_key'`)
    .first<{ value: string }>();
  try {
    return row?.value ? fromHex(row.value.trim()) : null;
  } catch {
    return null;
  }
}

/** Verify an ML-DSA-87 block signature over a block hash. */
export function verifyBlockSignature(blockHashHex: string, signatureHex: string | null, publicKey: Uint8Array): boolean {
  if (!signatureHex || signatureHex.length !== ML_DSA_87_SIG_HEX_LEN) return false;
  try {
    return ml_dsa87.verify(fromHex(signatureHex), fromHex(blockHashHex), publicKey);
  } catch {
    return false;
  }
}
