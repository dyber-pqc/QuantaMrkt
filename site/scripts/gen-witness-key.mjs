#!/usr/bin/env node
// Generate the ECDSA P-256 key that signs chain-head statements sent to
// Sigstore Rekor (see src/lib/witness.ts). The private key goes ONLY to
// stdout, to be piped straight into a Worker secret:
//
//   node scripts/gen-witness-key.mjs | npx wrangler secret put WITNESS_P256_PKCS8
//
// The public key is derived by the Worker and published at
// /.well-known/pqc-public-key (witness_key), so it needs no storage here.

const { subtle } = globalThis.crypto;

if (process.stdout.isTTY) {
  console.error('Refusing to print the private key to a terminal. Pipe stdout into `npx wrangler secret put WITNESS_P256_PKCS8`.');
  process.exit(2);
}

const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pkcs8 = Buffer.from(await subtle.exportKey('pkcs8', pair.privateKey)).toString('base64');
const spki = Buffer.from(await subtle.exportKey('spki', pair.publicKey));
const fp = Buffer.from(await subtle.digest('SHA-256', spki)).toString('hex');

process.stdout.write(pkcs8);
console.error(`Witness key generated. Public key SHA-256 fingerprint: ${fp}`);
