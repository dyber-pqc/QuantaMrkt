import type { APIRoute } from 'astro';
import { PROOF_FILE, PROOF_REPO, publisherDid } from '../../../lib/publishers';

/** GET /api/publishers/:namespace — verification status and keys. */
export const GET: APIRoute = async ({ params, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
  const db = (locals as any).runtime.env.DB as D1Database;
  const org = String(params.org ?? '');

  const pub = await db
    .prepare(`SELECT org, proof_repo, proof_revision, status, verified_at, last_checked_at, last_error FROM publishers WHERE org = ?`)
    .bind(org)
    .first<any>();
  if (!pub) return json({ error: 'Not a registered publisher', how_to: '/publishers' }, 404);

  const keys = await db
    .prepare(`SELECT public_key_hex, fingerprint, added_at, revoked_at FROM publisher_keys WHERE org = ? ORDER BY id`)
    .bind(pub.org)
    .all<any>();
  return json({
    namespace: pub.org,
    did: publisherDid(pub.org),
    status: pub.status,
    verified_at: pub.verified_at,
    last_checked_at: pub.last_checked_at,
    last_error: pub.last_error,
    proof: {
      repo: pub.proof_repo,
      revision: pub.proof_revision,
      url: `https://huggingface.co/${pub.proof_repo}/blob/${pub.proof_revision ?? 'main'}/${PROOF_FILE}`,
    },
    keys: (keys.results ?? []).map((k: any) => ({
      algorithm: 'ML-DSA-87',
      fingerprint_sha3_256: k.fingerprint,
      public_key_hex: k.public_key_hex,
      added_at: k.added_at,
      revoked_at: k.revoked_at,
      active: !k.revoked_at && pub.status === 'verified',
    })),
    proof_repo_name: PROOF_REPO,
  });
};
