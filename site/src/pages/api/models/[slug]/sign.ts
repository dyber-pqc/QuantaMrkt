import type { APIRoute } from 'astro';
import { getModelBySlug, logActivity } from '../../../../lib/db';
import { getApiUser } from '../../../../lib/api-auth';
import { appendLogEntry } from '../../../../lib/transparency';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { canonicalModelMessage, fromHex, keyFingerprint, toHex } from '../../../../lib/pqc-signer';
import { activePublisherKey, publisherDid } from '../../../../lib/publishers';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../../../lib/rate-limit';

/**
 * POST /api/models/:slug/sign
 *
 * Attach a third-party ML-DSA-87 attestation to a model's latest version.
 *
 * Body: {
 *   attestation_type: "publisher" | "auditor"   ("creator" = "publisher")
 *   algorithm:        "ML-DSA-87"
 *   signature_hex:    string   (ML-DSA-87 signature, hex)
 *   public_key_hex:   string   (signer public key, hex)
 *   signer_did?:      string   (auditor only; publishers get theirs from the registry)
 *   message_hash?:    string   (optional; must equal the server's value)
 * }
 *
 * publisher: the key must be an active key of the verified publisher that
 *   owns the Hugging Face namespace of the model (see /publishers). No login
 *   is needed: the signature itself proves possession of the key.
 * auditor: any signed-in user; the identity is self-asserted and shown as
 *   such.
 *
 * The server computes the canonical message for the version's current file
 * list (same format as the platform signer) and stores the signature only if
 * it verifies. Platform signatures are made inside the Worker and cannot be
 * submitted here, and an attestation does not mark the model verified.
 */
const ALLOWED_ATTESTATIONS = new Set(['publisher', 'creator', 'auditor']);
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

    if (!checkRateLimit(`sign:${getClientIp(request)}`, 30, 60_000)) return rateLimitResponse();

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
      algorithm,
      signature_hex,
      attestation_type,
      message_hash,
      public_key_hex,
    } = body;

    if (!algorithm || !signature_hex || !attestation_type || !public_key_hex) {
      return json(
        { error: 'Missing required fields: algorithm, signature_hex, attestation_type, public_key_hex' },
        400,
      );
    }
    if (!ALLOWED_ATTESTATIONS.has(attestation_type)) {
      return json(
        { error: 'Only publisher or auditor attestations can be submitted; platform signatures are made by the registry itself' },
        403,
      );
    }
    if (algorithm !== 'ML-DSA-87') {
      return json({ error: 'Only ML-DSA-87 signatures are accepted' }, 400);
    }
    const publicKeyHex = String(public_key_hex).trim().toLowerCase();
    const role: 'publisher' | 'auditor' = attestation_type === 'auditor' ? 'auditor' : 'publisher';

    // -- Identity -------------------------------------------------------------
    let signerDid: string;
    let user = null;
    if (role === 'publisher') {
      const namespace = String(model.hf_repo_id ?? '').split('/')[0] || String(model.author ?? '');
      const key = namespace ? await activePublisherKey(db, namespace, publicKeyHex) : null;
      if (!key) {
        return json(
          {
            error: `This key is not an active key of a verified publisher for the "${namespace}" namespace`,
            how_to: '/publishers',
          },
          403,
        );
      }
      signerDid = publisherDid(key.org);
    } else {
      if (!cronAuthed) {
        user = await getApiUser(locals, request);
        if (!user) return json({ error: 'Sign in (or use an API token) to submit an auditor attestation' }, 401);
      }
      signerDid = String(body.signer_did ?? '').trim();
      if (!signerDid) return json({ error: 'signer_did is required for auditor attestations' }, 400);
      if (signerDid.startsWith('did:web:quantamrkt.com')) {
        return json({ error: 'did:web:quantamrkt.com identities are assigned by the registry' }, 403);
      }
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
      valid = ml_dsa87.verify(fromHex(String(signature_hex)), digest, fromHex(publicKeyHex));
    } catch {
      valid = false;
    }
    if (!valid) {
      return json({ error: 'ML-DSA-87 signature does not verify for this model version and public key', message_hash: expectedHash }, 422);
    }

    // -- Idempotent: the same key attesting the same manifest is stored once --
    const existing = await db
      .prepare(
        `SELECT signed_at FROM signatures WHERE version_id = ? AND attestation_type = ? AND public_key_hex = ? AND message_hash = ?`,
      )
      .bind(versionId, role, publicKeyHex, expectedHash)
      .first<{ signed_at: string }>();
    if (existing) {
      return json({ ok: true, slug, version_id: versionId, attestation_type: role, signer_did: signerDid,
        message_hash: expectedHash, signed_at: existing.signed_at, duplicate: true });
    }

    // -- Insert signature into D1 -------------------------------------------
    const now = new Date().toISOString().replace('T', ' ').replace('Z', '').split('.')[0];

    await db
      .prepare(
        `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(versionId, signerDid, algorithm, String(signature_hex).toLowerCase(), role, now, expectedHash, publicKeyHex)
      .run();

    // -- Activity log -------------------------------------------------------
    if (user) {
      await logActivity(db, {
        userId: user.id,
        action: 'model.pqc_signed',
        target: slug,
        details: `${role} attestation (${algorithm}) by ${signerDid}`,
      });
    }

    // -- Transparency log ---------------------------------------------------
    await appendLogEntry(db, {
      action: 'model:pqc_signed',
      actor_did: signerDid,
      target_type: 'model',
      target_id: slug,
      metadata: {
        algorithm,
        attestation_type: role,
        message_hash: expectedHash,
        public_key_sha3_256: keyFingerprint(publicKeyHex),
      },
    });

    return json(
      {
        ok: true,
        slug,
        version_id: versionId,
        algorithm,
        attestation_type: role,
        signer_did: signerDid,
        message_hash: expectedHash,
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
