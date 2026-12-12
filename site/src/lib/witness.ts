// External witness for the block chain: the current chain head is recorded
// in Sigstore's public Rekor transparency log (run by OpenSSF / the Linux
// Foundation), which QuantaMrkt does not control. Anyone can later compare a
// witnessed block hash with /api/chain/blocks; a rewritten history would no
// longer match what Rekor recorded, with Rekor's own timestamp.
//
// Rekor's hashedrekord entries need a classical signature (it does not accept
// ML-DSA), so the witness statement is signed with a separate ECDSA P-256
// key (WITNESS_P256_PKCS8 secret, made with scripts/gen-witness-key.mjs).
// That key only vouches "this is the head we published at this time"; the
// blocks themselves stay ML-DSA-87 signed.

import { keyFingerprint } from './pqc-signer';

export interface WitnessEnv {
  DB: D1Database;
  WITNESS_P256_PKCS8?: string;
  /** Rekor instance (default https://rekor.sigstore.dev). */
  REKOR_URL?: string;
  /** Hours between witness entries (default 6). */
  WITNESS_INTERVAL_HOURS?: string;
}

export const DEFAULT_REKOR_URL = 'https://rekor.sigstore.dev';

const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const fromB64 = (s: string): Uint8Array => Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0));
const hex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

/** Convert a raw r||s ECDSA signature (WebCrypto) to ASN.1 DER (Rekor). */
function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array): number[] => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = [...b.subarray(i)];
    if (v[0] & 0x80) v.unshift(0);
    return [0x02, v.length, ...v];
  };
  const half = raw.length / 2;
  const body = [...int(raw.subarray(0, half)), ...int(raw.subarray(half))];
  return new Uint8Array([0x30, body.length, ...body]);
}

export interface WitnessKey {
  privateKey: CryptoKey;
  publicKeyPem: string;
}

let keyCache: { pkcs8: string; key: WitnessKey } | null = null;

export async function loadWitnessKey(pkcs8B64: string | undefined): Promise<WitnessKey | null> {
  if (!pkcs8B64) return null;
  if (keyCache?.pkcs8 === pkcs8B64) return keyCache.key;
  const privateKey = await crypto.subtle.importKey(
    'pkcs8', fromB64(pkcs8B64) as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'],
  );
  const jwk = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey;
  const pub = await crypto.subtle.importKey(
    'jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'],
  );
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pub)) as ArrayBuffer);
  const lines = b64(spki).match(/.{1,64}/g)!.join('\n');
  const key = { privateKey, publicKeyPem: `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n` };
  keyCache = { pkcs8: pkcs8B64, key };
  return key;
}

export interface WitnessResult {
  witnessed: boolean;
  block_number?: number;
  log_index?: number;
  reason?: string;
  error?: string;
}

/** Record the latest block in Rekor if the last witness is older than the interval. */
export async function witnessChainHead(env: WitnessEnv, opts: { force?: boolean } = {}): Promise<WitnessResult> {
  const db = env.DB;
  const key = await loadWitnessKey(env.WITNESS_P256_PKCS8);
  if (!key) return { witnessed: false, reason: 'WITNESS_P256_PKCS8 not set' };

  const intervalH = Number(env.WITNESS_INTERVAL_HOURS ?? 6);
  const last = await db
    .prepare(`SELECT block_number, created_at FROM chain_witness ORDER BY id DESC LIMIT 1`)
    .first<{ block_number: number; created_at: string }>();
  const head = await db
    .prepare(`SELECT block_number, block_hash, merkle_root, timestamp FROM chain_blocks ORDER BY block_number DESC LIMIT 1`)
    .first<{ block_number: number; block_hash: string; merkle_root: string; timestamp: string }>();
  if (!head) return { witnessed: false, reason: 'no blocks' };
  if (last && last.block_number >= head.block_number) return { witnessed: false, reason: 'head already witnessed' };
  if (!opts.force && last) {
    const age = Date.now() - Date.parse(last.created_at.replace(' ', 'T') + 'Z');
    if (age < intervalH * 3600_000) return { witnessed: false, reason: 'interval not reached' };
  }

  const active = await db
    .prepare(`SELECT public_key_hex FROM pqc_key_history WHERE status = 'active'`)
    .first<{ public_key_hex: string }>();
  const artifact = [
    'quantamrkt-chain-head v1',
    'site: quantamrkt.com',
    `block_number: ${head.block_number}`,
    `block_hash: ${head.block_hash}`,
    `merkle_root: ${head.merkle_root}`,
    `timestamp: ${head.timestamp}`,
    `signing_key_sha3_256: ${active ? keyFingerprint(active.public_key_hex) : 'none'}`,
    '',
  ].join('\n');
  const artifactBytes = new TextEncoder().encode(artifact);
  const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', artifactBytes)));
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, artifactBytes),
  );

  const logUrl = (env.REKOR_URL || DEFAULT_REKOR_URL).replace(/\/$/, '');
  const body = {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      signature: {
        content: b64(rawToDer(rawSig)),
        publicKey: { content: btoa(key.publicKeyPem) },
      },
      data: { hash: { algorithm: 'sha256', value: digest } },
    },
  };

  let res: Response;
  try {
    res = await fetch(`${logUrl}/api/v1/log/entries`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'User-Agent': 'QuantaMrkt-Witness/1.0' },
      body: JSON.stringify(body),
    });
  } catch (err: any) {
    return { witnessed: false, error: `Rekor unreachable: ${err.message}` };
  }
  if (res.status !== 201) {
    return { witnessed: false, error: `Rekor HTTP ${res.status}: ${(await res.text()).slice(0, 200)}` };
  }
  const json = (await res.json()) as Record<string, { logIndex: number; integratedTime: number }>;
  const [uuid, entry] = Object.entries(json)[0] ?? [];
  if (!uuid || !entry) return { witnessed: false, error: 'unexpected Rekor response' };

  await db
    .prepare(
      `INSERT INTO chain_witness (block_number, block_hash, artifact, artifact_sha256, log_url, log_uuid, log_index, integrated_time, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`,
    )
    .bind(head.block_number, head.block_hash, artifact, digest, logUrl, uuid, entry.logIndex, entry.integratedTime)
    .run();
  return { witnessed: true, block_number: head.block_number, log_index: entry.logIndex };
}
