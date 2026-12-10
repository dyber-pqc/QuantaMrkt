import type { APIRoute } from 'astro';

/**
 * Platform keypair status.
 *
 * GET  /api/internal/platform-keys   → { public_key_hex, private_key_hex: null, ... }
 * POST /api/internal/platform-keys   → 410 Gone
 *
 * Signing happens inside the Worker (src/lib/pqc-signer.ts). The private key
 * lives only in the PQC_SIGNING_KEY_1/_2 Worker secrets and is never returned or
 * accepted over HTTP. POST used to let the CI signing job overwrite the
 * published key with a freshly generated one, which left 307 signatures
 * unverifiable; it is disabled so the published key cannot be replaced
 * from outside. Rotation steps are in src/lib/pqc-signer.ts.
 */

function json(obj: unknown, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function authorized(request: Request, env: any): boolean {
  const provided = request.headers.get('x-cron-secret');
  return !!provided && !!env.CRON_SECRET && provided === env.CRON_SECRET;
}

export const GET: APIRoute = async ({ request, locals }) => {
  const env = (locals as any).runtime?.env;
  const db = env?.DB as D1Database | undefined;
  if (!db) return json({ error: 'Database not available' }, 500);
  if (!authorized(request, env)) {
    return json({ error: 'Unauthorized — valid X-Cron-Secret required' }, 401);
  }

  const row = await db
    .prepare(`SELECT value FROM platform_config WHERE key = 'ml_dsa_87_public_key'`)
    .first<{ value: string }>();

  return json({
    public_key_hex: row?.value || null,
    private_key_hex: null,
    signing: 'in-worker',
    note: 'The private key is a Worker secret and is not available over HTTP.',
  });
};

export const POST: APIRoute = async () =>
  json(
    {
      error:
        'Gone: the platform keypair can no longer be replaced over HTTP. ' +
        'Signing happens inside the Worker with a key held in Worker secrets.',
    },
    410,
  );
