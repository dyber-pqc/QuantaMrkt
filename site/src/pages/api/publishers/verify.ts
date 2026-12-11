import type { APIRoute } from 'astro';
import { verifyPublisher } from '../../../lib/publishers';
import { checkRateLimit, getClientIp, rateLimitResponse } from '../../../lib/rate-limit';

/**
 * POST /api/publishers/verify   { "namespace": "<hugging face org or user>" }
 *
 * Checks <namespace>/quantamrkt-publisher on Hugging Face and records the
 * publisher's ML-DSA-87 keys. See /publishers for the proof format.
 */
export const POST: APIRoute = async ({ request, locals }) => {
  const json = (obj: unknown, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
  if (!checkRateLimit(`publisher-verify:${getClientIp(request)}`, 10, 60 * 60_000)) return rateLimitResponse();

  let body: any;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON body' }, 400);
  }
  const namespace = String(body?.namespace ?? body?.org ?? '').trim();
  if (!namespace) return json({ error: 'namespace is required' }, 400);

  const env = (locals as any).runtime.env;
  const result = await verifyPublisher(env.DB as D1Database, namespace, env.HF_TOKEN);
  return json(result, result.ok ? 200 : 422);
};
