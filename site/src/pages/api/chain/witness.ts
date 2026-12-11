import type { APIRoute } from 'astro';

/**
 * GET /api/chain/witness — chain heads recorded in Sigstore Rekor.
 *
 * To check one independently: fetch the Rekor entry (rekor_entry_url),
 * confirm its data hash equals SHA-256 of `artifact`, and confirm the block
 * hash in `artifact` equals /api/chain/blocks/<block_number>.
 */
export const GET: APIRoute = async ({ locals }) => {
  const db = (locals as any).runtime.env.DB as D1Database;
  const rows = await db
    .prepare(
      `SELECT block_number, block_hash, artifact, artifact_sha256, log_url, log_uuid, log_index, integrated_time, created_at
       FROM chain_witness ORDER BY id DESC LIMIT 100`,
    )
    .all<any>();
  const entries = (rows.results ?? []).map((r: any) => ({
    block_number: r.block_number,
    block_hash: r.block_hash,
    artifact: r.artifact,
    artifact_sha256: r.artifact_sha256,
    log: r.log_url,
    log_index: r.log_index,
    log_uuid: r.log_uuid,
    integrated_time: new Date(r.integrated_time * 1000).toISOString(),
    rekor_entry_url: `${r.log_url}/api/v1/log/entries?logIndex=${r.log_index}`,
    search_url: r.log_url.includes('rekor.sigstore.dev') ? `https://search.sigstore.dev/?logIndex=${r.log_index}` : null,
  }));
  return new Response(JSON.stringify({ witness_log: 'Sigstore Rekor', entries }, null, 2), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=300' },
  });
};
