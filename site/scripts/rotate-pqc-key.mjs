#!/usr/bin/env node
// Rotate the platform ML-DSA-87 signing key.
//
// Generates a fresh 32-byte FIPS 204 key-generation seed. The seed goes ONLY
// to stdout, to be piped straight into a Worker secret, so it is never shown
// on screen or written to disk. The matching public key goes into a SQL file
// that retires the current key and publishes the new one.
//
// Run from site/:
//
//   1. node scripts/rotate-pqc-key.mjs --sql rotation.sql --reason "why" \
//        | npx wrangler secret put PQC_SIGNING_SEED
//      The Worker redeploys with the new seed. Until step 2 it refuses to
//      sign, because the seed no longer matches the published key; new
//      models are stored unsigned and signed later by the backfill.
//
//   2. npx wrangler d1 execute quantmrkt-db --remote --file rotation.sql
//      The new key becomes active and published; the old one is retired but
//      stays listed at /.well-known/pqc-public-key so old signatures verify.
//
//   3. Wait for the hourly runs. They log the new key to the transparency log
//      and re-sign every block and model signed by the retired key. Done when
//      /api/chain/verify shows signatures.retired_key = 0.
//
//   4. Delete the old private key:
//        npx wrangler secret delete PQC_SIGNING_KEY_1
//        npx wrangler secret delete PQC_SIGNING_KEY_2
//      (only needed the first time; later rotations just replace the seed)
//
// There is no backup of the seed. If the secret is ever lost, rotate again:
// signatures made with the lost key stay verifiable through its public key.

import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}

const sqlPath = arg('sql');
const reason = arg('reason') ?? 'scheduled rotation';
if (!sqlPath) {
  console.error('usage: node scripts/rotate-pqc-key.mjs --sql <out.sql> [--reason <text>] | npx wrangler secret put PQC_SIGNING_SEED');
  process.exit(2);
}
if (process.stdout.isTTY) {
  console.error('Refusing to print the secret seed to a terminal. Pipe stdout into `npx wrangler secret put PQC_SIGNING_SEED`.');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');
const sqlString = (s) => `'${String(s).replace(/'/g, "''")}'`;

const seed = randomBytes(32);
const { publicKey, secretKey } = ml_dsa87.keygen(seed);

// Sanity check before anything is published
const probe = sha3_256(randomBytes(32));
if (!ml_dsa87.verify(ml_dsa87.sign(probe, secretKey), probe, publicKey)) {
  console.error('Self-test failed; nothing written.');
  process.exit(1);
}

const pkHex = hex(publicKey);
writeFileSync(
  sqlPath,
  `-- ML-DSA-87 key rotation, generated ${new Date().toISOString()}
-- New key fingerprint (SHA3-256 of public key): ${hex(sha3_256(publicKey))}
UPDATE pqc_key_history
SET status = 'retired', retired_at = datetime('now'), retire_reason = ${sqlString(reason)}
WHERE status = 'active';

INSERT INTO pqc_key_history (public_key_hex, status, activated_at)
VALUES ('${pkHex}', 'active', datetime('now'));

UPDATE platform_config SET value = '${pkHex}', updated_at = datetime('now')
WHERE key = 'ml_dsa_87_public_key';
`,
);

process.stdout.write(hex(seed));
console.error(`New ML-DSA-87 key generated. Fingerprint ${hex(sha3_256(publicKey)).slice(0, 16)}...; SQL written to ${sqlPath}`);
