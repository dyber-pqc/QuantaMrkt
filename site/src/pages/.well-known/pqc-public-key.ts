import type { APIRoute } from 'astro';
import { getKeyHistory, keyFingerprint } from '../../lib/pqc-signer';
import { DEFAULT_REKOR_URL, loadWitnessKey } from '../../lib/witness';

/**
 * GET /.well-known/pqc-public-key
 *
 * The platform ML-DSA-87 public key, so anyone can independently verify the
 * registry and chain block signatures, plus every retired key so signatures
 * made before a key rotation stay checkable.
 */
export const GET: APIRoute = async ({ locals }) => {
  const env = (locals as any).runtime?.env ?? {};
  const db: D1Database | undefined = env.DB;

  let keys: Awaited<ReturnType<typeof getKeyHistory>> = [];
  if (db) {
    try {
      keys = await getKeyHistory(db);
    } catch {
      keys = [];
    }
  }
  const active = keys.find((k) => k.status === 'active');
  const publicKeyHex = active?.publicKeyHex || '';
  const witness = await loadWitnessKey(env.WITNESS_P256_PKCS8).catch(() => null);

  const payload = {
    algorithm: 'ML-DSA-87',
    did: 'did:web:quantamrkt.com:chain:authority',
    public_key_hex: publicKeyHex || 'NOT_YET_CONFIGURED',
    fingerprint_sha3_256: publicKeyHex ? keyFingerprint(publicKeyHex) : null,
    key_id: active?.id ?? null,
    key_type: 'FIPS 204 ML-DSA-87 (Dilithium5)',
    key_size_bytes: publicKeyHex ? publicKeyHex.length / 2 : 0,
    created_at: active?.activatedAt ?? null,
    usage: 'Platform model signing and chain block signatures',
    retired_keys: keys
      .filter((k) => k.status === 'retired')
      .map((k) => ({
        key_id: k.id,
        public_key_hex: k.publicKeyHex,
        fingerprint_sha3_256: keyFingerprint(k.publicKeyHex),
        activated_at: k.activatedAt,
        retired_at: k.retiredAt,
        reason: k.retireReason,
      })),
    // Classical key that signs chain-head statements sent to Sigstore Rekor
    // (Rekor does not accept ML-DSA). See /api/chain/witness.
    witness_key: witness
      ? {
          algorithm: 'ECDSA P-256 / SHA-256',
          public_key_pem: witness.publicKeyPem,
          log: env.REKOR_URL || DEFAULT_REKOR_URL,
          entries: '/api/chain/witness',
        }
      : null,
    verify_endpoint: '/api/verify',
    documentation: '/pqc-key',
  };

  return new Response(JSON.stringify(payload, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=300',
      'Access-Control-Allow-Origin': '*',
    },
  });
};
