// HuggingFace Auto-Sync Engine
// Fetches top models from HuggingFace API and syncs them into QuantaMrkt D1

import { sha256, appendLogEntry } from './transparency';
import { getPlatformSigner } from './pqc-signer';
import type { ModelSignature, PlatformSigner } from './pqc-signer';

// ---- Types ----

export interface SyncResult {
  updated: number;
  created: number;
  errors: string[];
}

interface HFModelSummary {
  _id: string;
  id: string;          // e.g. "meta-llama/Llama-3-8B"
  modelId: string;
  author?: string;
  sha?: string;
  downloads: number;
  likes: number;
  tags?: string[];
  pipeline_tag?: string;
  library_name?: string;
  lastModified?: string;
  private?: boolean;
  cardData?: Record<string, any>;
  siblings?: { rfilename: string; size?: number; lfs?: { sha256?: string; size?: number } }[];
  description?: string;
  license?: string;
}

// Pipeline categories to fetch — expanded coverage across all major AI tasks
const HF_CATEGORIES: { filter: string; limit: number }[] = [
  { filter: 'text-generation', limit: 50 },
  { filter: 'text-to-image', limit: 25 },
  { filter: 'image-text-to-text', limit: 20 },
  { filter: 'automatic-speech-recognition', limit: 20 },
  { filter: 'text-to-speech', limit: 15 },
  { filter: 'feature-extraction', limit: 20 },
  { filter: 'sentence-similarity', limit: 15 },
  { filter: 'text-classification', limit: 15 },
  { filter: 'token-classification', limit: 10 },
  { filter: 'question-answering', limit: 10 },
  { filter: 'summarization', limit: 10 },
  { filter: 'translation', limit: 10 },
  { filter: 'fill-mask', limit: 10 },
  { filter: 'image-classification', limit: 15 },
  { filter: 'image-segmentation', limit: 10 },
  { filter: 'object-detection', limit: 10 },
  { filter: 'depth-estimation', limit: 8 },
  { filter: 'video-classification', limit: 8 },
  { filter: 'text-to-video', limit: 8 },
  { filter: 'zero-shot-classification', limit: 10 },
  { filter: 'zero-shot-image-classification', limit: 8 },
  { filter: 'audio-classification', limit: 10 },
  { filter: 'voice-activity-detection', limit: 5 },
  { filter: 'tabular-classification', limit: 5 },
  { filter: 'tabular-regression', limit: 5 },
  { filter: 'reinforcement-learning', limit: 8 },
  { filter: 'robotics', limit: 5 },
];

// ---- Tag Processing ----

/** Prefixes to filter OUT from HuggingFace tags */
const EXCLUDED_TAG_PREFIXES = [
  'dataset:',
  'arxiv:',
  'license:',
  'region:',
  'deploy:',
];
const EXCLUDED_TAG_EXACT = [
  'endpoints_compatible',
  'text-embeddings-inference',
];

/** Known display-name overrides for common tags */
const TAG_DISPLAY_NAMES: Record<string, string> = {
  'pytorch': 'PyTorch',
  'safetensors': 'Safetensors',
  'tensorflow': 'TensorFlow',
  'jax': 'JAX',
  'onnx': 'ONNX',
  'gguf': 'GGUF',
  'gptq': 'GPTQ',
  'awq': 'AWQ',
  'transformers': 'Transformers',
  'text-generation': 'Text Generation',
  'text-generation-inference': 'Text Generation',
  'image-generation': 'Image Generation',
  'text-to-image': 'Text-to-Image',
  'image-text-to-text': 'Image-Text-to-Text',
  'sentence-similarity': 'Sentence Similarity',
  'feature-extraction': 'Feature Extraction',
  'automatic-speech-recognition': 'Speech Recognition',
  'text-classification': 'Text Classification',
  'token-classification': 'Token Classification',
  'question-answering': 'Question Answering',
  'fill-mask': 'Fill Mask',
  'summarization': 'Summarization',
  'translation': 'Translation',
  'conversational': 'Conversational',
  'zero-shot-classification': 'Zero-Shot Classification',
  'bert': 'BERT',
  'gpt2': 'GPT-2',
  'llama': 'LLaMA',
  'mistral': 'Mistral',
  'gemma': 'Gemma',
  'phi': 'Phi',
  'qwen': 'Qwen',
  'falcon': 'Falcon',
  'mpt': 'MPT',
  'bloom': 'BLOOM',
  'opt': 'OPT',
  'stablelm': 'StableLM',
  'codellama': 'CodeLlama',
  'starcoder': 'StarCoder',
  'whisper': 'Whisper',
  'en': 'English',
  'zh': 'Chinese',
  'fr': 'French',
  'de': 'German',
  'es': 'Spanish',
  'ja': 'Japanese',
  'ko': 'Korean',
  'ru': 'Russian',
};

/** Two-letter ISO language codes for filtering */
const LANGUAGE_CODES = new Set([
  'aa','ab','af','ak','am','an','ar','as','av','ay','az','ba','be','bg','bh','bi','bm','bn','bo','br',
  'bs','ca','ce','ch','co','cr','cs','cu','cv','cy','da','de','dv','dz','ee','el','en','eo','es','et',
  'eu','fa','ff','fi','fj','fo','fr','fy','ga','gd','gl','gn','gu','gv','ha','he','hi','ho','hr','ht',
  'hu','hy','hz','ia','id','ie','ig','ii','ik','io','is','it','iu','ja','jv','ka','kg','ki','kj','kk',
  'kl','km','kn','ko','kr','ks','ku','kv','kw','ky','la','lb','lg','li','ln','lo','lt','lu','lv','mg',
  'mh','mi','mk','ml','mn','mr','ms','mt','my','na','nb','nd','ne','ng','nl','nn','no','nr','nv','ny',
  'oc','oj','om','or','os','pa','pi','pl','ps','pt','qu','rm','rn','ro','ru','rw','sa','sc','sd','se',
  'sg','si','sk','sl','sm','sn','so','sq','sr','ss','st','su','sv','sw','ta','te','tg','th','ti','tk',
  'tl','tn','to','tr','ts','tt','tw','ty','ug','uk','ur','uz','ve','vi','vo','wa','wo','xh','yi','yo',
  'za','zh','zu',
]);

/**
 * Process and clean HuggingFace tags for display.
 * Filters out noise, limits count, and formats for display.
 */
export function processHfTags(rawTags: string[], pipelineTag?: string | null): string[] {
  const cleaned: string[] = [];

  // Add pipeline_tag first if available
  if (pipelineTag && !EXCLUDED_TAG_EXACT.includes(pipelineTag)) {
    cleaned.push(pipelineTag);
  }

  // Separate language tags for special handling
  const langTags: string[] = [];

  for (const tag of rawTags) {
    const lower = tag.toLowerCase();

    // Skip if already added via pipeline_tag
    if (lower === pipelineTag?.toLowerCase()) continue;

    // Filter out excluded prefixes
    if (EXCLUDED_TAG_PREFIXES.some(prefix => lower.startsWith(prefix))) continue;

    // Filter out exact excluded tags
    if (EXCLUDED_TAG_EXACT.includes(lower)) continue;

    // Check if this is a language code
    if (LANGUAGE_CODES.has(lower)) {
      langTags.push(tag);
      continue;
    }

    // Keep the tag
    if (!cleaned.includes(tag)) {
      cleaned.push(tag);
    }
  }

  // Only include language tags if 3 or fewer
  if (langTags.length <= 3) {
    for (const lt of langTags) {
      if (!cleaned.includes(lt)) {
        cleaned.push(lt);
      }
    }
  }

  // Limit to max 6 tags
  const limited = cleaned.slice(0, 6);

  // Capitalize for display
  return limited.map(tag => formatTagDisplay(tag));
}

/** Format a single tag for display */
function formatTagDisplay(tag: string): string {
  const lower = tag.toLowerCase();
  if (TAG_DISPLAY_NAMES[lower]) return TAG_DISPLAY_NAMES[lower];
  // Capitalize first letter of each word
  return tag
    .split('-')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join('-');
}

// ---- Sync budget ----
//
// Every number here is chosen to fit the Cloudflare Workers *Free* plan:
//   - 50 external subrequests per invocation (HF API calls)
//   - 50 D1 queries per invocation (a db.batch() counts as one)
//   - 100,000 D1 rows written per day, 5,000,000 rows read per day
//   - 500 MB per D1 database
// The sync runs hourly, so per-run numbers are multiplied by 24.

/** How deep into each category's top-by-downloads list we look. */
const CATEGORY_DEPTH_MULTIPLIER = 8;
/** HF API max page size. */
const HF_PAGE_MAX = 1000;
/** Categories fetched per run (one HF request each). Full rotation = ~5 h. */
const CATEGORIES_PER_RUN = 6;
/** New models inserted per run. Each costs 1 HF request + 3 D1 queries and
 *  writes ~80 rows (model, version, ~30 files, indexes, log entry). */
const MAX_NEW_MODELS_PER_RUN = 8;
/** New datasets inserted per run. Each costs 3 D1 queries (insert batch +
 *  log entry) and no HF request: the list response has what we store. */
const MAX_NEW_DATASETS_PER_RUN = 40;
/** Dataset categories fetched per run (one HF request each). */
const DATASET_CATEGORIES_PER_RUN = 6;
/** How deep into each dataset category's top-by-downloads list we look. */
const DATASET_CATEGORY_DEPTH = 150;
/** Hard ceiling on stored HF datasets. A dataset is one model row, one
 *  version, one signature and one log entry (~3 KB), so 25,000 is ~75 MB. */
export const DEFAULT_MAX_HF_DATASETS = 25000;
/** Hard ceiling on stored HF models. ~12 KB each incl. file rows, so 5,000
 *  models is ~60 MB, well under the 500 MB Free limit. Raise with care:
 *  unindexed searches (LIKE '%q%') read every row. */
export const DEFAULT_MAX_HF_MODELS = 5000;
/** Skip stat updates unless downloads moved by at least this fraction. */
const STATS_CHANGE_THRESHOLD = 0.01;

const HF_HEADERS = { 'User-Agent': 'QuantaMrkt/1.0 (+https://quantamrkt.com)' };

export interface SyncOptions {
  /** Stop inserting new HF models once this many are stored. */
  maxModels?: number;
}

interface ExistingRow {
  id: number;
  hf_repo_id: string;
  downloads: number;
  likes: number;
}

/** Look up many repo ids in one query (json_each keeps it to one bound param). */
async function findExisting(
  db: D1Database,
  repoIds: string[],
  categoryClause: string,
): Promise<Map<string, ExistingRow>> {
  const map = new Map<string, ExistingRow>();
  if (repoIds.length === 0) return map;
  const rows = await db
    .prepare(
      `SELECT id, hf_repo_id, downloads, likes FROM models
       WHERE hf_repo_id IN (SELECT value FROM json_each(?)) AND ${categoryClause}`,
    )
    .bind(JSON.stringify(repoIds))
    .all<ExistingRow>();
  for (const r of rows.results ?? []) map.set(r.hf_repo_id, r);
  return map;
}

function statsChanged(row: ExistingRow, downloads: number, likes: number): boolean {
  if (likes !== row.likes) return true;
  const base = Math.max(row.downloads, 1);
  return Math.abs(downloads - row.downloads) / base >= STATS_CHANGE_THRESHOLD;
}

/** Update stats for existing rows in a single batch. Returns rows updated. */
async function updateStats(
  db: D1Database,
  items: { row: ExistingRow; downloads: number; likes: number }[],
): Promise<number> {
  const changed = items.filter((i) => statsChanged(i.row, i.downloads, i.likes));
  if (changed.length === 0) return 0;
  await db.batch(
    changed.map((i) =>
      db
        .prepare(`UPDATE models SET downloads = ?, likes = ?, updated_at = datetime('now') WHERE id = ?`)
        .bind(i.downloads, i.likes, i.row.id),
    ),
  );
  return changed.length;
}

async function fetchHfList<T>(url: string, label: string, result: SyncResult): Promise<T[]> {
  try {
    const res = await fetch(url, { headers: HF_HEADERS });
    if (!res.ok) {
      result.errors.push(`HF API error for ${label}: ${res.status}`);
      return [];
    }
    return (await res.json()) as T[];
  } catch (err: any) {
    result.errors.push(`Fetch error for ${label}: ${err.message}`);
    return [];
  }
}

function rotate<T>(list: T[], perRun: number): T[] {
  const hourOfDay = new Date().getUTCHours();
  const start = (hourOfDay * perRun) % list.length;
  const out: T[] = [];
  for (let i = 0; i < Math.min(perRun, list.length); i++) out.push(list[(start + i) % list.length]);
  return out;
}

// ---- Main Sync Function ----

export async function syncHuggingFaceModels(
  db: D1Database,
  opts: SyncOptions = {},
): Promise<SyncResult> {
  const result: SyncResult = { updated: 0, created: 0, errors: [] };
  const maxModels = opts.maxModels ?? DEFAULT_MAX_HF_MODELS;

  // 1. Fetch the top-N lists for this hour's categories (1 subrequest each)
  const seen = new Set<string>();
  const fetched: HFModelSummary[] = [];
  for (const cat of rotate(HF_CATEGORIES, CATEGORIES_PER_RUN)) {
    const limit = Math.min(cat.limit * CATEGORY_DEPTH_MULTIPLIER, HF_PAGE_MAX);
    const url = `https://huggingface.co/api/models?sort=downloads&direction=-1&limit=${limit}&filter=${encodeURIComponent(cat.filter)}`;
    for (const m of await fetchHfList<HFModelSummary>(url, cat.filter, result)) {
      if (m.private || seen.has(m.id)) continue;
      seen.add(m.id);
      fetched.push(m);
    }
  }
  if (fetched.length === 0) return result;

  // 2. Which of these do we already have? (1 query)
  const existing = await findExisting(
    db,
    fetched.map((m) => m.id),
    "COALESCE(category, 'model') != 'dataset'",
  );

  // 3. Refresh stats for known models (1 batch, only rows that changed)
  const known = fetched
    .filter((m) => existing.has(m.id))
    .map((m) => ({ row: existing.get(m.id)!, downloads: m.downloads || 0, likes: m.likes || 0 }));
  try {
    result.updated = await updateStats(db, known);
  } catch (err: any) {
    result.errors.push(`Stats update failed: ${err.message}`);
  }

  // 4. Insert new models, most-downloaded first, within the storage cap
  const storedRow = await db
    .prepare(`SELECT COUNT(hf_repo_id) AS n FROM models WHERE hf_repo_id IS NOT NULL AND COALESCE(category, 'model') != 'dataset'`)
    .first<{ n: number }>();
  const room = Math.max(0, maxModels - (storedRow?.n ?? 0));
  const newOnes = fetched
    .filter((m) => !existing.has(m.id))
    .sort((a, b) => (b.downloads || 0) - (a.downloads || 0))
    .slice(0, Math.min(MAX_NEW_MODELS_PER_RUN, room));

  const signer = newOnes.length > 0 ? await getPlatformSigner(db) : null;
  if (newOnes.length > 0 && !signer) result.errors.push('PQC signer unavailable: new models stored unsigned');
  for (const hfModel of newOnes) {
    try {
      await insertModel(db, hfModel, result, signer);
    } catch (err: any) {
      result.errors.push(`Error syncing ${hfModel.id}: ${err.message}`);
    }
  }

  return result;
}

// ---- Dataset Sync ----

// Each run fetches DATASET_CATEGORIES_PER_RUN of these (rotating by hour)
// and inserts the most-downloaded datasets it doesn't have yet.
const HF_DATASET_CATEGORIES: string[] = [
  // tasks
  'task_categories:text-generation',
  'task_categories:question-answering',
  'task_categories:text-classification',
  'task_categories:token-classification',
  'task_categories:summarization',
  'task_categories:translation',
  'task_categories:fill-mask',
  'task_categories:sentence-similarity',
  'task_categories:feature-extraction',
  'task_categories:text-retrieval',
  'task_categories:zero-shot-classification',
  'task_categories:table-question-answering',
  'task_categories:image-classification',
  'task_categories:object-detection',
  'task_categories:image-segmentation',
  'task_categories:image-to-text',
  'task_categories:text-to-image',
  'task_categories:visual-question-answering',
  'task_categories:document-question-answering',
  'task_categories:depth-estimation',
  'task_categories:video-classification',
  'task_categories:automatic-speech-recognition',
  'task_categories:audio-classification',
  'task_categories:text-to-speech',
  'task_categories:tabular-classification',
  'task_categories:tabular-regression',
  'task_categories:time-series-forecasting',
  'task_categories:reinforcement-learning',
  'task_categories:robotics',
  // modalities
  'modality:image',
  'modality:audio',
  'modality:video',
  'modality:tabular',
  'modality:timeseries',
  'modality:3d',
  'modality:geospatial',
  // languages
  'language:en',
  'language:zh',
  'language:fr',
  'language:de',
  'language:es',
  'language:ja',
  'language:ko',
  'language:ru',
  'language:ar',
  'language:hi',
  'language:pt',
  'multilinguality:multilingual',
  // sizes
  'size_categories:1K<n<10K',
  'size_categories:10K<n<100K',
  'size_categories:100K<n<1M',
  'size_categories:1M<n<10M',
  'size_categories:10M<n<100M',
  'size_categories:100M<n<1B',
];

export async function syncHuggingFaceDatasets(db: D1Database, opts: { maxDatasets?: number } = {}): Promise<SyncResult> {
  const result: SyncResult = { updated: 0, created: 0, errors: [] };
  const maxDatasets = opts.maxDatasets ?? DEFAULT_MAX_HF_DATASETS;
  const seen = new Set<string>();
  const fetched: any[] = [];

  for (const filter of rotate(HF_DATASET_CATEGORIES, DATASET_CATEGORIES_PER_RUN)) {
    const url = `https://huggingface.co/api/datasets?sort=downloads&direction=-1&limit=${DATASET_CATEGORY_DEPTH}&filter=${encodeURIComponent(filter)}`;
    for (const d of await fetchHfList<any>(url, filter, result)) {
      if (d.private || d.disabled || seen.has(d.id)) continue;
      seen.add(d.id);
      fetched.push(d);
    }
  }
  if (fetched.length === 0) return result;

  const existing = await findExisting(db, fetched.map((d) => d.id), "category = 'dataset'");

  const known = fetched
    .filter((d) => existing.has(d.id))
    .map((d) => ({ row: existing.get(d.id)!, downloads: d.downloads || 0, likes: d.likes || 0 }));
  try {
    result.updated = await updateStats(db, known);
  } catch (err: any) {
    result.errors.push(`Dataset stats update failed: ${err.message}`);
  }

  const storedRow = await db
    .prepare(`SELECT COUNT(*) AS n FROM models WHERE category = 'dataset'`)
    .first<{ n: number }>();
  const room = Math.max(0, maxDatasets - (storedRow?.n ?? 0));
  const newOnes = fetched
    .filter((d) => !existing.has(d.id))
    .sort((a, b) => (b.downloads || 0) - (a.downloads || 0))
    .slice(0, Math.min(MAX_NEW_DATASETS_PER_RUN, room));
  const signer = newOnes.length > 0 ? await getPlatformSigner(db) : null;
  if (newOnes.length > 0 && !signer) result.errors.push('PQC signer unavailable: new datasets stored unsigned');
  for (const ds of newOnes) {
    try {
      await insertDataset(db, ds, result, signer);
    } catch (err: any) {
      result.errors.push(`Error syncing ${ds.id}: ${err.message}`);
    }
  }

  return result;
}

/** Insert one dataset: 1 batch + transparency log entry. */
async function insertDataset(
  db: D1Database,
  hfDs: any,
  result: SyncResult,
  signer: PlatformSigner | null,
): Promise<void> {
  const repoId = hfDs.id as string;
  const slug = repoId.replace(/\//g, '--').toLowerCase();
  const [author, ...nameParts] = repoId.split('/');
  const datasetName = nameParts.join('/') || repoId;
  const description = hfDs.description || hfDs.cardData?.description || null;
  const tags = processHfTags(hfDs.tags || [], null);
  const license = licenseText(hfDs.cardData?.license) ?? licenseText(hfDs.license) ?? licenseFromTags(hfDs.tags);

  const manifestHash = await sha256(`dataset:${repoId}|${new Date().toISOString()}`);
  const sig = signer ? signer.signModel(slug, 'v1.0.0', []) : null;

  const stmts: D1PreparedStatement[] = [
    db
      .prepare(
        `INSERT INTO models (slug, name, author, description, tags, license, framework, parameters, downloads, likes, verified, category, source_url, source_platform, hf_repo_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, 'dataset', ?, 'huggingface', ?, datetime('now'), datetime('now'))`,
      )
      .bind(
        slug, datasetName, author, description, JSON.stringify(tags), license,
        hfDs.downloads || 0, hfDs.likes || 0, sig ? 1 : 0,
        `https://huggingface.co/datasets/${repoId}`, repoId,
      ),
    db
      .prepare(
        `INSERT INTO model_versions (model_id, version, manifest_hash, file_count, total_size, r2_manifest_key, created_at)
         VALUES (${MODEL_ID_BY_SLUG}, 'v1.0.0', ?, 0, 0, ?, datetime('now'))`,
      )
      .bind(slug, manifestHash, `manifests/datasets/${slug}/v1.0.0.json`),
  ];
  if (sig) stmts.push(insertSignatureStmt(db, slug, sig));
  await db.batch(stmts);

  await appendLogEntry(db, {
    action: 'dataset:submitted',
    actor_did: 'did:quantamrkt:sync:huggingface',
    target_type: 'dataset',
    target_id: slug,
    metadata: {
      name: datasetName, author, source: 'huggingface-sync', hf_repo_id: repoId,
      downloads: hfDs.downloads || 0,
    },
  });

  result.created++;
}

// ---- Single Model Insert ----

// Subselects let one db.batch() insert a model and all its child rows without
// a round trip for each generated id. slug is UNIQUE and indexed.
const MODEL_ID_BY_SLUG = '(SELECT id FROM models WHERE slug = ?)';
const VERSION_ID_BY_SLUG = `(SELECT mv.id FROM model_versions mv JOIN models m ON m.id = mv.model_id
   WHERE m.slug = ? AND mv.version = 'v1.0.0')`;

/** INSERT for a real platform signature on the slug's v1.0.0 version. */
function insertSignatureStmt(db: D1Database, slug: string, sig: ModelSignature): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO signatures (version_id, signer_did, algorithm, signature_hex, attestation_type, signed_at, message_hash, public_key_hex)
       VALUES (${VERSION_ID_BY_SLUG}, ?, ?, ?, ?, datetime('now'), ?, ?)`,
    )
    .bind(slug, sig.signer_did, sig.algorithm, sig.signature_hex, sig.attestation_type, sig.message_hash, sig.public_key_hex);
}

/**
 * A model card's license as text. Cards may list several licenses
 * (`license: [mit]` in the YAML arrives as an array), which D1 can't bind.
 */
export function licenseText(value: unknown): string | null {
  const parts = (Array.isArray(value) ? value : [value])
    .filter((v): v is string | number => typeof v === 'string' || typeof v === 'number')
    .map((v) => String(v).trim())
    .filter(Boolean);
  return parts.length ? parts.join(', ') : null;
}

/** The license from HF's `license:<id>` tags (list responses carry no card data). */
export function licenseFromTags(tags: unknown): string | null {
  if (!Array.isArray(tags)) return null;
  return licenseText(tags.filter((t) => typeof t === 'string' && t.startsWith('license:')).map((t: string) => t.slice(8)));
}

/** Same scoring the registry has always used for synced models. */
export function assessHndl(totalSize: number, downloads: number, pipelineTag: string | null, license: string | null) {
  let riskScore = 40;
  const sizeGB = totalSize / (1024 * 1024 * 1024);
  if (sizeGB > 100) riskScore += 30;
  else if (sizeGB > 10) riskScore += 20;
  else if (sizeGB > 1) riskScore += 10;

  if (downloads > 1_000_000) riskScore += 15;
  else if (downloads > 100_000) riskScore += 10;
  else if (downloads > 10_000) riskScore += 5;

  if (['text-generation', 'image-generation', 'text-to-image', 'image-text-to-text'].includes(pipelineTag || '')) {
    riskScore += 10;
  }

  if (!license || license.includes('proprietary') || license.includes('non-commercial')) {
    riskScore += 5;
  }

  riskScore = Math.min(100, riskScore);
  const riskLevel = riskScore >= 80 ? 'CRITICAL' : riskScore >= 60 ? 'HIGH' : riskScore >= 40 ? 'MEDIUM' : 'LOW';
  const shelfLifeYears = riskScore >= 80 ? 15 : riskScore >= 60 ? 10 : riskScore >= 40 ? 7 : 5;
  const recommendation =
    riskLevel === 'CRITICAL' ? 'Immediate migration to PQC recommended.'
    : riskLevel === 'HIGH' ? 'Plan PQC migration within 6 months.'
    : riskLevel === 'MEDIUM' ? 'Monitor and prepare migration plan.'
    : 'Follow PQC best practices.';

  return { riskScore, riskLevel, shelfLifeYears, recommendation };
}

/** Insert one new model: 1 HF request, 1 batch, 1 transparency log entry. */
async function insertModel(
  db: D1Database,
  hfModel: HFModelSummary,
  result: SyncResult,
  signer: PlatformSigner | null,
): Promise<void> {
  const repoId = hfModel.id;
  const slug = repoId.replace(/\//g, '--').toLowerCase();

  const detailRes = await fetch(`https://huggingface.co/api/models/${repoId}?blobs=true`, { headers: HF_HEADERS });
  if (!detailRes.ok) {
    result.errors.push(`HF detail API error for ${repoId}: ${detailRes.status}`);
    return;
  }
  const detailedModel = (await detailRes.json()) as HFModelSummary;

  const [author, ...nameParts] = repoId.split('/');
  const modelName = nameParts.join('/') || repoId;
  const description = detailedModel.description || detailedModel.cardData?.description || null;
  const pipelineTag = detailedModel.pipeline_tag || hfModel.pipeline_tag || null;
  const license = licenseText(detailedModel.cardData?.license) ?? licenseText(detailedModel.license) ?? licenseText((hfModel as any).license);
  const downloads = detailedModel.downloads || hfModel.downloads || 0;
  const likes = detailedModel.likes || hfModel.likes || 0;
  const tags = processHfTags(detailedModel.tags || [], pipelineTag);

  const files = (detailedModel.siblings || []).map((f) => ({
    filename: f.rfilename || 'unknown',
    hash: f.lfs?.sha256 || 'pending-verification',
    size: f.lfs?.size || f.size || 0,
  }));
  const totalSize = files.reduce((sum, f) => sum + f.size, 0);

  const manifestHash = await sha256(`${repoId}|${new Date().toISOString()}|${files.map((f) => f.hash).join('|')}`);
  // Real ML-DSA-87 registry signature over the canonical file manifest
  const sig = signer ? signer.signModel(slug, 'v1.0.0', files) : null;
  const hndl = assessHndl(totalSize, downloads, pipelineTag, license);

  const stmts: D1PreparedStatement[] = [
    db
      .prepare(
        `INSERT INTO models (slug, name, author, description, tags, license, framework, parameters, downloads, likes, verified, category, source_url, source_platform, hf_repo_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 'model', ?, 'huggingface', ?, datetime('now'), datetime('now'))`,
      )
      .bind(
        slug, modelName, author, description, JSON.stringify(tags), license,
        pipelineTag, downloads, likes, sig ? 1 : 0, `https://huggingface.co/${repoId}`, repoId,
      ),
    db
      .prepare(
        `INSERT INTO model_versions (model_id, version, manifest_hash, file_count, total_size, r2_manifest_key, created_at)
         VALUES (${MODEL_ID_BY_SLUG}, 'v1.0.0', ?, ?, ?, ?, datetime('now'))`,
      )
      .bind(slug, manifestHash, files.length, totalSize, `manifests/${slug}/v1.0.0.json`),
    db
      .prepare(
        `INSERT INTO hndl_assessments (model_id, risk_level, risk_score, shelf_life_years, sensitivity, recommendation, assessed_at)
         VALUES (${MODEL_ID_BY_SLUG}, ?, ?, ?, ?, ?, datetime('now'))`,
      )
      .bind(slug, hndl.riskLevel, hndl.riskScore, hndl.shelfLifeYears, pipelineTag, hndl.recommendation),
  ];
  if (files.length > 0) {
    // All files in one statement: the file list travels as a JSON param
    stmts.push(
      db
        .prepare(
          `INSERT INTO model_files (version_id, filename, sha3_256_hash, size)
           SELECT v.id, json_extract(j.value, '$.filename'), json_extract(j.value, '$.hash'), json_extract(j.value, '$.size')
           FROM json_each(?) j,
                (SELECT mv.id AS id FROM model_versions mv JOIN models m ON m.id = mv.model_id
                 WHERE m.slug = ? AND mv.version = 'v1.0.0') v`,
        )
        .bind(JSON.stringify(files), slug),
    );
  }

  // Signature last: its version_id subselect needs the version row above
  if (sig) stmts.push(insertSignatureStmt(db, slug, sig));

  // One transaction: either the whole model lands or none of it does
  await db.batch(stmts);

  await appendLogEntry(db, {
    action: 'model:submitted',
    actor_did: 'did:quantamrkt:sync:huggingface',
    target_type: 'model',
    target_id: slug,
    metadata: {
      name: modelName,
      author,
      source: 'huggingface-sync',
      hf_repo_id: repoId,
      file_count: files.length,
      risk_level: hndl.riskLevel,
      risk_score: hndl.riskScore,
    },
  });

  result.created++;
}
