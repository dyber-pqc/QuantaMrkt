import type { APIRoute } from 'astro';
import { runScheduledSync } from '../../../lib/scheduled-sync';

/**
 * Manual sync endpoint. The same job runs automatically from the Cloudflare
 * Cron Trigger in wrangler.toml (see src/worker.ts); this route stays for
 * manual runs and external schedulers.
 * Requires X-Cron-Secret header matching CRON_SECRET env var.
 */
export const POST: APIRoute = async ({ request, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj, null, 2), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });

  try {
    const env = (locals as any).runtime.env;
    const expectedSecret = env.CRON_SECRET;

    const providedSecret = request.headers.get('x-cron-secret');
    if (!expectedSecret || providedSecret !== expectedSecret) {
      return json({ error: 'Unauthorized' }, 401);
    }

    const results = await runScheduledSync(env, 'http');
    return json({ success: true, ...results });
  } catch (err: any) {
    return json({ error: err.message || 'Internal server error' }, 500);
  }
};

// Also accept GET for easier testing/cron services that only support GET
export const GET: APIRoute = async (ctx) => POST(ctx);
