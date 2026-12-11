import type { APIRoute } from 'astro';

/**
 * POST /api/config/public-key → 410 Gone
 *
 * This used to let any signed-in user (or anyone with CRON_SECRET) replace
 * the published platform public key, which would let them pass off their
 * own signatures as platform signatures. The published key now changes only
 * through a key rotation (scripts/rotate-pqc-key.mjs), which records it in
 * pqc_key_history and the transparency log.
 */
export const POST: APIRoute = async () =>
  new Response(
    JSON.stringify({
      error: 'Gone: the platform public key cannot be changed over HTTP. See /.well-known/pqc-public-key.',
    }),
    { status: 410, headers: { 'Content-Type': 'application/json' } },
  );
