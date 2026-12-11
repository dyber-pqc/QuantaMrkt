// PQC Block Chain Engine
// Certificate transparency log with block headers, Merkle trees, and ML-DSA signatures
// Not a full consensus blockchain — a verifiable, hash-chained block structure

import { sha256 } from './transparency';
import { getKeyHistory, getPlatformSigner, verifyBlockSignature, ML_DSA_87_SIG_HEX_LEN } from './pqc-signer';

// ---- Types ----

export interface Block {
  id: number;
  block_number: number;
  timestamp: string;
  previous_block_hash: string;
  merkle_root: string;
  entries_count: number;
  entry_range_start: number;
  entry_range_end: number;
  block_hash: string;
  signature: string | null;
  signer_did: string;
  /** pqc_key_history.id of the key that signed this block. */
  signing_key_id: number | null;
}

export interface ChainVerification {
  valid: boolean;
  blocks_checked: number;
  first_invalid?: number;
  latest_block?: number;
  errors: string[];
  /** Blocks carrying a valid ML-DSA-87 signature by the platform key. */
  signatures_valid?: number;
  /** Blocks with no real signature yet (pre-2026-12 stubs awaiting re-signing). */
  signatures_missing?: number;
  /** Blocks with a valid signature by a retired key, awaiting re-signing. */
  signatures_retired_key?: number;
}

const SIGNER_DID = 'did:web:quantamrkt.com:chain:authority';

// ---- Merkle Tree ----

/** Compute Merkle root from a list of hex hash strings */
export async function computeMerkleRoot(hashes: string[]): Promise<string> {
  if (hashes.length === 0) {
    return await sha256('empty');
  }
  if (hashes.length === 1) {
    return hashes[0];
  }

  let level = [...hashes];

  while (level.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        nextLevel.push(await sha256(level[i] + level[i + 1]));
      } else {
        // Odd node: hash with itself
        nextLevel.push(await sha256(level[i] + level[i]));
      }
    }
    level = nextLevel;
  }

  return level[0];
}

// ---- Block Header Hash ----

async function computeBlockHash(
  blockNumber: number,
  previousBlockHash: string,
  merkleRoot: string,
  timestamp: string,
): Promise<string> {
  const data = `${blockNumber}|${previousBlockHash}|${merkleRoot}|${timestamp}`;
  return sha256(data);
}

// ---- ML-DSA-87 Block Signature ----

/** Real ML-DSA-87 signature over the 32-byte block hash and the id of the
 *  key that made it; nulls if the platform key is unavailable (never a
 *  placeholder). */
async function signBlockHash(
  db: D1Database,
  blockHash: string,
): Promise<{ signature: string | null; keyId: number | null }> {
  const signer = await getPlatformSigner(db);
  return signer
    ? { signature: signer.signBlockHash(blockHash), keyId: signer.keyId }
    : { signature: null, keyId: null };
}

/**
 * Re-sign blocks that lack a signature by the active key: legacy placeholder
 * signatures (64-char SHA-256 stubs written before real signing existed) and
 * blocks signed by a key that has since been retired. The block hash itself
 * is unchanged, so the hash chain and Merkle roots are unaffected.
 */
export async function resignLegacyBlocks(db: D1Database, limit: number): Promise<number> {
  if (limit <= 0) return 0;
  const signer = await getPlatformSigner(db);
  if (!signer) return 0;
  const rows = await db
    .prepare(
      `SELECT id, block_hash FROM chain_blocks
       WHERE signature IS NULL OR LENGTH(signature) != ?
          OR signing_key_id IS NULL OR signing_key_id != ?
       ORDER BY block_number ASC LIMIT ?`,
    )
    .bind(ML_DSA_87_SIG_HEX_LEN, signer.keyId, limit)
    .all<{ id: number; block_hash: string }>();
  const blocks = rows.results ?? [];
  if (blocks.length === 0) return 0;
  await db.batch(
    blocks.map((b) =>
      db
        .prepare('UPDATE chain_blocks SET signature = ?, signer_did = ?, signing_key_id = ? WHERE id = ?')
        .bind(signer.signBlockHash(b.block_hash), SIGNER_DID, signer.keyId, b.id),
    ),
  );
  return blocks.length;
}

// ---- Core Functions ----

/** Create the genesis block (block 0) */
export async function createGenesisBlock(db: D1Database): Promise<Block> {
  // Check if genesis already exists
  const existing = await db
    .prepare('SELECT * FROM chain_blocks WHERE block_number = 0')
    .first();

  if (existing) {
    return parseBlock(existing);
  }

  const timestamp = new Date().toISOString().replace('T', ' ').replace('Z', '').split('.')[0];
  const previousBlockHash = '0000000000000000000000000000000000000000000000000000000000000000';
  const merkleRoot = await sha256('genesis:quantamrkt:pqc-chain');
  const blockHash = await computeBlockHash(0, previousBlockHash, merkleRoot, timestamp);
  const { signature, keyId } = await signBlockHash(db, blockHash);

  const result = await db
    .prepare(
      `INSERT INTO chain_blocks (block_number, timestamp, previous_block_hash, merkle_root, entries_count, entry_range_start, entry_range_end, block_hash, signature, signer_did, signing_key_id)
       VALUES (0, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?)
       RETURNING *`,
    )
    .bind(timestamp, previousBlockHash, merkleRoot, blockHash, signature, SIGNER_DID, keyId)
    .first();

  if (!result) throw new Error('Failed to create genesis block');
  return parseBlock(result);
}

/** Create the next block from unblocked transparency log entries */
export async function createBlock(db: D1Database): Promise<Block | null> {
  // Ensure genesis exists
  const latestBlock = await getLatestBlock(db);
  if (!latestBlock) {
    // Create genesis first, then try again
    await createGenesisBlock(db);
    return createBlock(db);
  }

  // Get transparency log entries after the last block's range
  const lastEnd = latestBlock.entry_range_end;
  const entries = await db
    .prepare(
      'SELECT sequence_number, payload_hash FROM transparency_log WHERE sequence_number > ? ORDER BY sequence_number ASC',
    )
    .bind(lastEnd)
    .all<{ sequence_number: number; payload_hash: string }>();

  const rows = entries.results ?? [];
  if (rows.length === 0) return null;

  // Compute Merkle root from entry payload hashes
  const hashes = rows.map((r) => r.payload_hash);
  const merkleRoot = await computeMerkleRoot(hashes);

  const timestamp = new Date().toISOString().replace('T', ' ').replace('Z', '').split('.')[0];
  const blockNumber = latestBlock.block_number + 1;
  const previousBlockHash = latestBlock.block_hash;
  const entryRangeStart = rows[0].sequence_number;
  const entryRangeEnd = rows[rows.length - 1].sequence_number;

  const blockHash = await computeBlockHash(blockNumber, previousBlockHash, merkleRoot, timestamp);
  const { signature, keyId } = await signBlockHash(db, blockHash);

  const result = await db
    .prepare(
      `INSERT INTO chain_blocks (block_number, timestamp, previous_block_hash, merkle_root, entries_count, entry_range_start, entry_range_end, block_hash, signature, signer_did, signing_key_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       RETURNING *`,
    )
    .bind(
      blockNumber,
      timestamp,
      previousBlockHash,
      merkleRoot,
      rows.length,
      entryRangeStart,
      entryRangeEnd,
      blockHash,
      signature,
      SIGNER_DID,
      keyId,
    )
    .first();

  if (!result) throw new Error('Failed to create block');
  return parseBlock(result);
}

/** Verify the entire chain integrity */
export async function verifyBlockChain(db: D1Database): Promise<ChainVerification> {
  const blocksResult = await db
    .prepare('SELECT * FROM chain_blocks ORDER BY block_number ASC')
    .all();

  const blocks = (blocksResult.results ?? []).map(parseBlock);

  if (blocks.length === 0) {
    return { valid: true, blocks_checked: 0, errors: [] };
  }

  // The chain is append-only, so a result computed for the same tip block
  // is still correct. Skip re-reading the whole log on repeat views.
  const tip = blocks[blocks.length - 1];
  // Include signature lengths and signing keys so re-signing invalidates the memo
  const sigChars = blocks.reduce((n, b) => n + (b.signature?.length ?? 0), 0);
  const keyIds = blocks.reduce((n, b) => n + (b.signing_key_id ?? 0), 0);
  // Key statuses too, so a rotation is reflected at once
  const keys = await getKeyHistory(db);
  const keyState = keys.map((k) => `${k.id}${k.status[0]}`).join(',');
  const memoKey = `${blocks.length}:${tip.block_hash}:${sigChars}:${keyIds}:${keyState}`;
  if (verifyMemo && verifyMemo.key === memoKey && verifyMemo.expires > Date.now()) {
    return verifyMemo.result;
  }

  // Load every log entry hash in ONE query. Fetching per block meant one D1
  // query per block, which took ~90 s at 900 blocks and would hit the
  // Workers limit of 1,000 queries per request.
  const entryRows = await db
    .prepare('SELECT sequence_number, payload_hash FROM transparency_log ORDER BY sequence_number ASC')
    .all<{ sequence_number: number; payload_hash: string }>();
  const hashBySeq = new Map<number, string>();
  for (const r of entryRows.results ?? []) hashBySeq.set(r.sequence_number, r.payload_hash);

  const keyById = new Map(keys.map((k) => [k.id, k]));
  const activeKey = keys.find((k) => k.status === 'active') ?? null;
  let signaturesValid = 0;
  let signaturesMissing = 0;
  let signaturesRetiredKey = 0;

  const errors: string[] = [];

  for (let i = 0; i < blocks.length; i++) {
    const block = blocks[i];

    // Verify block number sequence
    if (block.block_number !== i) {
      errors.push(`Block ${i}: expected block_number ${i}, got ${block.block_number}`);
      return {
        valid: false,
        blocks_checked: i,
        first_invalid: block.block_number,
        latest_block: blocks[blocks.length - 1].block_number,
        errors,
      };
    }

    // Verify hash chain (skip genesis)
    if (i > 0) {
      const prevBlock = blocks[i - 1];
      if (block.previous_block_hash !== prevBlock.block_hash) {
        errors.push(
          `Block ${block.block_number}: previous_block_hash mismatch. Expected ${prevBlock.block_hash}, got ${block.previous_block_hash}`,
        );
        return {
          valid: false,
          blocks_checked: i,
          first_invalid: block.block_number,
          latest_block: blocks[blocks.length - 1].block_number,
          errors,
        };
      }
    }

    // Verify block hash
    const expectedHash = await computeBlockHash(
      block.block_number,
      block.previous_block_hash,
      block.merkle_root,
      block.timestamp,
    );
    if (block.block_hash !== expectedHash) {
      errors.push(
        `Block ${block.block_number}: block_hash mismatch. Expected ${expectedHash}, got ${block.block_hash}`,
      );
      return {
        valid: false,
        blocks_checked: i,
        first_invalid: block.block_number,
        latest_block: blocks[blocks.length - 1].block_number,
        errors,
      };
    }

    // Verify the ML-DSA-87 signature. Legacy placeholder signatures (not
    // ML-DSA length) are counted as missing until re-signed; a signature of
    // ML-DSA length that fails verification is a real error.
    // Each block is checked against the key recorded for it (the active key
    // when none is recorded). A valid signature by a retired key is counted
    // separately until the block is re-signed.
    const blockKey = (block.signing_key_id != null ? keyById.get(block.signing_key_id) : null) ?? activeKey;
    if (!block.signature || block.signature.length !== ML_DSA_87_SIG_HEX_LEN) {
      signaturesMissing++;
    } else if (blockKey && verifyBlockSignature(block.block_hash, block.signature, blockKey.publicKey)) {
      if (blockKey.status === 'active') signaturesValid++;
      else signaturesRetiredKey++;
    } else {
      errors.push(`Block ${block.block_number}: ML-DSA-87 signature does not verify`);
      return {
        valid: false,
        blocks_checked: i,
        first_invalid: block.block_number,
        latest_block: blocks[blocks.length - 1].block_number,
        errors,
        signatures_valid: signaturesValid,
        signatures_missing: signaturesMissing,
        signatures_retired_key: signaturesRetiredKey,
      };
    }

    // Verify Merkle root for non-genesis blocks
    if (block.block_number > 0 && block.entries_count > 0) {
      const entryHashes: string[] = [];
      for (let seq = block.entry_range_start; seq <= block.entry_range_end; seq++) {
        const h = hashBySeq.get(seq);
        if (h !== undefined) entryHashes.push(h);
      }
      const expectedMerkle = await computeMerkleRoot(entryHashes);

      if (block.merkle_root !== expectedMerkle) {
        errors.push(
          `Block ${block.block_number}: merkle_root mismatch. Expected ${expectedMerkle}, got ${block.merkle_root}`,
        );
        return {
          valid: false,
          blocks_checked: i + 1,
          first_invalid: block.block_number,
          latest_block: blocks[blocks.length - 1].block_number,
          errors,
        };
      }
    }
  }

  const result: ChainVerification = {
    valid: true,
    blocks_checked: blocks.length,
    latest_block: tip.block_number,
    errors: [],
    signatures_valid: signaturesValid,
    signatures_missing: signaturesMissing,
    signatures_retired_key: signaturesRetiredKey,
  };
  verifyMemo = { key: memoKey, expires: Date.now() + VERIFY_MEMO_TTL_MS, result };
  return result;
}

const VERIFY_MEMO_TTL_MS = 10 * 60 * 1000;
let verifyMemo: { key: string; expires: number; result: ChainVerification } | null = null;

/** Get a block by number */
export async function getBlock(db: D1Database, blockNumber: number): Promise<Block | null> {
  const row = await db
    .prepare('SELECT * FROM chain_blocks WHERE block_number = ?')
    .bind(blockNumber)
    .first();

  if (!row) return null;
  return parseBlock(row);
}

/** Get the latest block */
export async function getLatestBlock(db: D1Database): Promise<Block | null> {
  const row = await db
    .prepare('SELECT * FROM chain_blocks ORDER BY block_number DESC LIMIT 1')
    .first();

  if (!row) return null;
  return parseBlock(row);
}

/** Get blocks with pagination (latest first) */
export async function getBlocks(
  db: D1Database,
  opts: { limit?: number; offset?: number } = {},
): Promise<{ blocks: Block[]; total: number }> {
  const limit = opts.limit ?? 20;
  const offset = opts.offset ?? 0;

  const countResult = await db
    .prepare('SELECT COUNT(*) as total FROM chain_blocks')
    .first<{ total: number }>();
  const total = countResult?.total ?? 0;

  const result = await db
    .prepare('SELECT * FROM chain_blocks ORDER BY block_number DESC LIMIT ? OFFSET ?')
    .bind(limit, offset)
    .all();

  const blocks = (result.results ?? []).map(parseBlock);
  return { blocks, total };
}

/** Get entries for a specific block */
export async function getBlockEntries(
  db: D1Database,
  blockNumber: number,
): Promise<Record<string, unknown>[]> {
  const block = await getBlock(db, blockNumber);
  if (!block || block.entries_count === 0) return [];

  const result = await db
    .prepare(
      'SELECT * FROM transparency_log WHERE sequence_number >= ? AND sequence_number <= ? ORDER BY sequence_number ASC',
    )
    .bind(block.entry_range_start, block.entry_range_end)
    .all();

  return result.results ?? [];
}

// ---- Helpers ----

function parseBlock(row: Record<string, unknown>): Block {
  return {
    id: row.id as number,
    block_number: row.block_number as number,
    timestamp: row.timestamp as string,
    previous_block_hash: row.previous_block_hash as string,
    merkle_root: row.merkle_root as string,
    entries_count: row.entries_count as number,
    entry_range_start: row.entry_range_start as number,
    entry_range_end: row.entry_range_end as number,
    block_hash: row.block_hash as string,
    signature: (row.signature as string) || null,
    signer_did: (row.signer_did as string) || SIGNER_DID,
    signing_key_id: (row.signing_key_id as number | null) ?? null,
  };
}
