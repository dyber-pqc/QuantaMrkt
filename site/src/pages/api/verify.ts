import type { APIRoute } from 'astro';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { fromHex, getPlatformPublicKey, PLATFORM_DID } from '../../lib/pqc-signer';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../lib/rate-limit';

/**
 * POST /api/verify
 * Body: { manifestHash, signature, publicKeyHex?, signerDid? }
 *
 * Verifies an ML-DSA-87 (FIPS 204) signature over `manifestHash` (the hex
 * SHA3-256 message hash, or a 64-hex block hash). Without `publicKeyHex`
 * the platform public key is used.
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
  let publicKey: Uint8Array | null;
  try {
    message = fromHex(manifestHash.trim());
    sig = fromHex(signature.trim());
    publicKey = typeof body.publicKeyHex === 'string' && body.publicKeyHex
      ? fromHex(body.publicKeyHex.trim())
      : await getPlatformPublicKey((locals as any).runtime.env.DB as D1Database);
  } catch {
    return json({ error: 'manifestHash, signature and publicKeyHex must be hex' }, 400);
  }
  if (!publicKey) return json({ error: 'Platform public key not configured' }, 503);

  let verified = false;
  try {
    verified = ml_dsa87.verify(sig, message, publicKey);
  } catch {
    verified = false;
  }

  return json({
    verified,
    manifestHash,
    signerDid: signerDid || (body.publicKeyHex ? 'did:pqaid:unknown' : PLATFORM_DID),
    algorithm: 'ML-DSA-87',
    verifiedAt: new Date().toISOString(),
    message: verified ? 'ML-DSA-87 signature is valid' : 'ML-DSA-87 signature is NOT valid for this message and key',
  });
};
