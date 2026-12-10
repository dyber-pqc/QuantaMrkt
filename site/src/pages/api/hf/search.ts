import type { APIRoute } from 'astro';
import { annotateLocal, cleanQuery, searchHuggingFace, MAX_LIMIT } from '../../../lib/hf-live';
import type { HfKind, HfSort } from '../../../lib/hf-live';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../../lib/rate-limit';

/**
 * GET /api/hf/search?q=llama&kind=model|dataset&sort=downloads|likes|updated&limit=20
 *
 * Live search across all public HuggingFace models/datasets. Nothing is
 * written to D1; each hit carries `local_slug` when it is already in the
 * registry.
 */
export const GET: APIRoute = async ({ url, request, locals }) => {
  const json = (obj: unknown, status = 200, cache = true) =>
    new Response(JSON.stringify(obj), {
      status,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        ...(cache && status === 200 ? { 'Cache-Control': 'public, max-age=300' } : {}),
      },
    });

  if (!checkRateLimit(`hf-search:${getClientIp(request)}`, 30, 60_000)) {
    return rateLimitResponse();
  }

  const q = cleanQuery(url.searchParams.get('q'));
  if (!q) return json({ error: 'q must be at least 2 characters' }, 400, false);

  const kind: HfKind = url.searchParams.get('kind') === 'dataset' ? 'dataset' : 'model';
  const sortParam = url.searchParams.get('sort');
  const sort: HfSort = sortParam === 'likes' || sortParam === 'updated' ? sortParam : 'downloads';
  const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '20', 10) || 20, 1), MAX_LIMIT);

  const { hits, error } = await searchHuggingFace({ q, kind, sort, limit });
  if (error) return json({ error, hits: [] }, 502, false);

  const db = (locals as any).runtime?.env?.DB as D1Database | undefined;
  return json({ q, kind, sort, hits: await annotateLocal(db, hits) });
};
