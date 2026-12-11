import type { APIRoute } from 'astro';
import { getModelBySlug, logActivity } from '../../../../lib/db';
import { getApiUser } from '../../../../lib/api-auth';
import { appendLogEntry } from '../../../../lib/transparency';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { canonicalModelMessage, fromHex, PLATFORM_DID, toHex } from '../../../../lib/pqc-signer';

/**
 * POST /api/models/:slug/sign
 *
 * Attach a third-party ML-DSA-87 attestation (creator or auditor) to a
 * model's latest version.
 *
 * Body: {
 *   signer_did:       string   (the signer's own DID, not the platform's)
 *   algorithm:        "ML-DSA-87"
 *   signature_hex:    string   (ML-DSA-87 signature, hex)
 *   attestation_type: "creator" | "auditor"
 *   public_key_hex:   string   (signer public key, hex)
 *   message_hash?:    string   (optional; must equal the server's value)
 * }
 *
 * The server computes the canonical message for the version's current file
 * list (same format as the platform signer) and stores the signature only if
 * it verifies. Platform signatures are made inside the Worker and cannot be
 * submitted here, and an attestation does not mark the model verified.
 */
const ALLOWED_ATTESTATIONS = new Set(['creator', 'auditor']);
export const POST: APIRoute = async ({ params, request, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });

  try {
    // -- Auth ----------------------------------------------------------------
    // Two accepted auth mechanisms:
    //   1. X-Cron-Secret    — scheduled signing pipeline (GitLab CI / cron)
    //   2. Bearer/session   — interactive user signing via getApiUser
    const env = (locals as any).runtime?.env;
    const cronProvided = request.headers.get('x-cron-secret');
    const cronAuthed = !!cronProvided && !!env?.CRON_SECRET && cronProvided === env.CRON_SECRET;

    let user = null;
    if (!cronAuthed) {
      user = await getApiUser(locals, request);
      if (!user) {
        return json({ error: 'Unauthorized' }, 401);
      }
    }

    // -- Params --------------------------------------------------------------
    const slug = params.slug;
    if (!slug) {
      return json({ error: 'Missing slug parameter' }, 400);
    }

    const db = (locals as any).runtime.env.DB as D1Database;
    const model = await getModelBySlug(db, slug);
    if (!model) {
      return json({ error: 'Model not found' }, 404);
    }

    // -- Body ----------------------------------------------------------------
    const body = (await request.json()) as Record<string, any>;
    const {
      signer_did,
      algorithm,
      signature_hex,
      attestation_type,
      message_hash,
      public_key_hex,
    } = body;

    if (!signer_did || !algorithm || !signature_hex || !attestation_type || !public_key_hex) {
      return json(
        { error: 'Missing required fields: signer_did, algorithm, signature_hex, attestation_type, public_key_hex' },
        400,
      );
    }
    if (signer_did === PLATFORM_DID || !ALLOWED_ATTESTATIONS.has(attestation_type)) {
      return json(
        { error: 'Only creator or auditor attestations can be submitted; platform signatures are made by the registry itself' },
        403,
      );
    }
    if (algorithm !== 'ML-DSA-87') {
      return json({ error: 'Only ML-DSA-87 signatures are accepted' }, 400);
    }

    // -- Resolve the latest version_id --------------------------------------
    const latestVersion = model.versions?.[0];
    if (!latestVersion) {
      return json({ error: 'Model has no versions — cannot attach signature' }, 400);
    }
    const versionId = latestVersion.id;

    // -- Verify the signature over the server-computed canonical message ----
    const fileRows = await db
      .prepare('SELECT filename, sha3_256_hash, size FROM model_files WHERE version_id = ?')
      .bind(versionId)
      .all<{ filename: string; sha3_256_hash: string | null; size: number }>();
    const digest = sha3_256(
      new TextEncoder().encode(canonicalModelMessage(slug, latestVersion.version, fileRows.results ?? [])),
    );
    const expectedHash = toHex(digest);
    if (message_hash && String(message_hash).toLowerCase() !== expectedHash) {
      return json({ error: 'message_hash does not match the current file manifest of this version', expected: expectedHash }, 422);
    }
    let valid = false;
    try {
      valid = ml_dsa87.verify(fromHex(String(signature_hex)), digest, fromHex(String(public_key_hex)));
    } catch {
      valid = false;
    }
    if (!valid) {
      return json({ error: 'ML-DSA-87 signature does not verify for this model version and public key', message_hash: expectedHash }, 422);
    }

    // -- Insert signature into D1 -------------------------------------------
    const now = new Date().toISOString().replace('T', ' ').replace('Z', '').split('.')[0];

    await db
      .prepare(
        `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(versionId, signer_did, algorithm, signature_hex, attestation_type, now, expectedHash, public_key_hex)
      .run();

    // -- Activity log -------------------------------------------------------
    if (user) {
      await logActivity(db, {
        userId: user.id,
        action: 'model.pqc_signed',
        target: slug,
        details: `PQC signed with ${algorithm} by ${signer_did}`,
      });
    }

    // -- Transparency log ---------------------------------------------------
    await appendLogEntry(db, {
      action: 'model:pqc_signed',
      actor_did: signer_did,
      target_type: 'model',
      target_id: slug,
      metadata: {
        algorithm,
        attestation_type,
        message_hash: expectedHash,
        public_key_hex: public_key_hex
          ? `${public_key_hex.slice(0, 32)}...${public_key_hex.slice(-32)}`
          : null,
      },
    });

    return json(
      {
        ok: true,
        slug,
        version_id: versionId,
        algorithm,
        attestation_type,
        signed_at: now,
      },
      201,
    );
  } catch (err: any) {
    return new Response(JSON.stringify({ error: err.message || 'Internal error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
};
