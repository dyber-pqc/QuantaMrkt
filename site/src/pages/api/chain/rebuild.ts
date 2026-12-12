import type { APIRoute } from 'astro';

/**
 * POST /api/chain/rebuild → 410 Gone
 *
 * This used to delete every chain block and re-mint the chain, with no
 * authentication (only a per-IP rate limit), so anyone could have replaced
 * the chain's history. The chain is append-only; there is no rebuild.
 */
export const POST: APIRoute = async () =>
  new Response(
    JSON.stringify({ error: 'Gone: the chain is append-only and cannot be rebuilt.' }),
    { status: 410, headers: { 'Content-Type': 'application/json' } },
  );
