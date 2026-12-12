// Live HuggingFace search.
//
// Lets visitors search every public model and dataset on HuggingFace
// without storing any of it in D1. Results come straight from the HF API,
// cached at Cloudflare's edge (free, does not touch D1), and are annotated
// with a link to our own page when the repo is already in the registry.

export type HfKind = 'model' | 'dataset';
export type HfSort = 'downloads' | 'likes' | 'updated';

export interface HfSearchHit {
  id: string;              // "org/name"
  author: string;
  name: string;
  kind: HfKind;
  downloads: number;
  likes: number;
  pipeline_tag: string | null;
  last_modified: string | null;
  hf_url: string;
  /** Our slug, if this repo is already in the registry. */
  local_slug: string | null;
}

export interface HfSearchResult {
  hits: HfSearchHit[];
  error: string | null;
}

const HF_API = 'https://huggingface.co/api';
const EDGE_CACHE_SECONDS = 600;
const DEFAULT_TIMEOUT_MS = 3000;
export const MAX_QUERY_LENGTH = 100;
export const MAX_LIMIT = 50;

const SORT_PARAM: Record<HfSort, string> = {
  downloads: 'downloads',
  likes: 'likes',
  updated: 'lastModified',
};

/** Normalize user input; returns null when there is nothing worth searching. */
export function cleanQuery(raw: string | null | undefined): string | null {
  const q = (raw ?? '').trim().slice(0, MAX_QUERY_LENGTH);
  return q.length >= 2 ? q : null;
}

export async function searchHuggingFace(opts: {
  q: string;
  kind?: HfKind;
  sort?: HfSort;
  limit?: number;
  timeoutMs?: number;
}): Promise<HfSearchResult> {
  const kind = opts.kind ?? 'model';
  const sort = SORT_PARAM[opts.sort ?? 'downloads'] ?? 'downloads';
  const limit = Math.max(1, Math.min(opts.limit ?? 20, MAX_LIMIT));

  const url =
    `${HF_API}/${kind === 'dataset' ? 'datasets' : 'models'}` +
    `?search=${encodeURIComponent(opts.q)}&sort=${sort}&direction=-1&limit=${limit}`;

  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'QuantaMrkt/1.0 (+https://quantamrkt.com)', Accept: 'application/json' },
      signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS),
      // Cache identical searches at the edge so repeat queries never reach HF
      cf: { cacheTtl: EDGE_CACHE_SECONDS, cacheEverything: true },
    } as RequestInit);

    if (!res.ok) return { hits: [], error: `HuggingFace returned ${res.status}` };

    const raw = (await res.json()) as any[];
    const hits = (Array.isArray(raw) ? raw : [])
      .filter((m) => m && typeof m.id === 'string' && !m.private)
      .map((m): HfSearchHit => {
        const [author, ...rest] = m.id.split('/');
        return {
          id: m.id,
          author: rest.length ? author : '',
          name: rest.length ? rest.join('/') : m.id,
          kind,
          downloads: Number(m.downloads) || 0,
          likes: Number(m.likes) || 0,
          pipeline_tag: m.pipeline_tag ?? null,
          last_modified: m.lastModified ?? m.last_modified ?? null,
          hf_url: `https://huggingface.co/${kind === 'dataset' ? 'datasets/' : ''}${m.id}`,
          local_slug: null,
        };
      });
    return { hits, error: null };
  } catch (err: any) {
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return { hits: [], error: timedOut ? 'HuggingFace search timed out' : 'HuggingFace search failed' };
  }
}

/**
 * Mark hits that already exist in the registry. One indexed query
 * (idx_models_hf_repo), reading roughly one row per hit.
 */
export async function annotateLocal(db: D1Database | undefined, hits: HfSearchHit[]): Promise<HfSearchHit[]> {
  if (!db || hits.length === 0) return hits;
  try {
    const rows = await db
      .prepare(
        `SELECT slug, hf_repo_id, category FROM models
         WHERE hf_repo_id IN (SELECT value FROM json_each(?))`,
      )
      .bind(JSON.stringify(hits.map((h) => h.id)))
      .all<{ slug: string; hf_repo_id: string; category: string | null }>();

    const byKey = new Map<string, string>();
    for (const r of rows.results ?? []) {
      const kind: HfKind = r.category === 'dataset' ? 'dataset' : 'model';
      byKey.set(`${kind}:${r.hf_repo_id}`, r.slug);
    }
    return hits.map((h) => ({ ...h, local_slug: byKey.get(`${h.kind}:${h.id}`) ?? null }));
  } catch {
    return hits;
  }
}

/** Where a hit should link on our site. */
export function hitHref(hit: HfSearchHit): string {
  if (hit.local_slug) return `/models/${hit.local_slug}`;
  // Any HF model gets a free on-the-fly HNDL scan page; datasets link out
  return hit.kind === 'model' ? `/scan/hf/${hit.id}` : hit.hf_url;
}
