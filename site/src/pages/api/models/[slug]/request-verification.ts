import type { APIRoute } from 'astro';
import { requestVerification } from '../../../../lib/file-verifier';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../../../lib/rate-limit';

/**
 * POST /api/models/:slug/request-verification
 *
 * Queue a model for independent file verification (download, SHA3-256 and
 * SHA-256 hashing, scanning). Runs pick it up within minutes, ahead of the
 * regular top-models rotation.
 */
export const POST: APIRoute = async ({ params, request, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
  if (!checkRateLimit(`verify-request:${getClientIp(request)}`, 5, 60 * 60_000)) return rateLimitResponse();

  const db = (locals as any).runtime.env.DB as D1Database;
  const model = await db
    .prepare(`SELECT id, slug, hf_repo_id, COALESCE(category, 'model') AS category FROM models WHERE slug = ?`)
    .bind(params.slug ?? '')
    .first<{ id: number; slug: string; hf_repo_id: string | null; category: string }>();
  if (!model) return json({ error: 'Model not found' }, 404);
  if (!model.hf_repo_id || model.category === 'dataset') {
    return json({ error: 'Only Hugging Face models can be verified' }, 400);
  }
  const done = await db
    .prepare(
      `SELECT 1 FROM verification_records r
       WHERE r.version_id = (SELECT id FROM model_versions WHERE model_id = ? ORDER BY created_at DESC LIMIT 1)`,
    )
    .bind(model.id)
    .first();
  if (done) return json({ slug: model.slug, status: 'already_verified' });

  await requestVerification(db, model.id);
  return json({ slug: model.slug, status: 'queued' }, 202);
};
