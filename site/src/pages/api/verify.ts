import type { APIRoute } from 'astro';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { fromHex, getKeyHistory, keyFingerprint, PLATFORM_DID } from '../../lib/pqc-signer';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../lib/rate-limit';

/**
 * POST /api/verify
 * Body: { manifestHash, signature, publicKeyHex?, signerDid? }
 *
 * Verifies an ML-DSA-87 (FIPS 204) signature over `manifestHash` (the hex
 * SHA3-256 message hash, or a 64-hex block hash).
 *
 * With `publicKeyHex`, that key is used. Without it, every platform key is
 * tried, active first, so signatures made before a key rotation still
 * verify. The response says which platform key matched and whether it is
 * active or retired.
 */
export const POST: APIRoute = async ({ request, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });

  if (!checkRateLimit(`verify:${getClientIp(request)}`, 60, 60_000)) return rateLimitResponse();

  let body: any;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON body' }, 400);
  }
  const { manifestHash, signature, signerDid } = body ?? {};
  if (typeof manifestHash !== 'string' || typeof signature !== 'string') {
    return json({ error: 'Missing required fields: manifestHash, signature' }, 400);
  }

  let message: Uint8Array;
  let sig: Uint8Array;
  let givenKey: Uint8Array | null = null;
  try {
    message = fromHex(manifestHash.trim());
    sig = fromHex(signature.trim());
    if (typeof body.publicKeyHex === 'string' && body.publicKeyHex) givenKey = fromHex(body.publicKeyHex.trim());
  } catch {
    return json({ error: 'manifestHash, signature and publicKeyHex must be hex' }, 400);
  }

  const check = (pk: Uint8Array): boolean => {
    try {
      return ml_dsa87.verify(sig, message, pk);
    } catch {
      return false;
    }
  };

  const platformKeys = await getKeyHistory((locals as any).runtime.env.DB as D1Database);
  let verified = false;
  let matched: (typeof platformKeys)[number] | undefined;

  if (givenKey) {
    verified = check(givenKey);
    const givenHex = body.publicKeyHex.trim().toLowerCase();
    matched = platformKeys.find((k) => k.publicKeyHex.trim().toLowerCase() === givenHex);
  } else {
    if (platformKeys.length === 0) return json({ error: 'Platform public key not configured' }, 503);
    matched = platformKeys.find((k) => check(k.publicKey));
    verified = !!matched;
  }

  return json({
    verified,
    manifestHash,
    signerDid: signerDid || (givenKey && !matched ? 'did:pqaid:unknown' : PLATFORM_DID),
    algorithm: 'ML-DSA-87',
    platform_key: matched
      ? {
          key_id: matched.id,
          status: matched.status,
          fingerprint_sha3_256: keyFingerprint(matched.publicKeyHex),
          retired_at: matched.retiredAt,
        }
      : null,
    verifiedAt: new Date().toISOString(),
    message: verified
      ? matched?.status === 'retired'
        ? 'ML-DSA-87 signature is valid, made with a retired platform key'
        : 'ML-DSA-87 signature is valid'
      : 'ML-DSA-87 signature is NOT valid for this message and key',
  });
};
