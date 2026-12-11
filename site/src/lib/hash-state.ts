// Resumable SHA3-256 + SHA-256 for files too large to hash in one Worker run.
//
// The verifier hashes a large file over several cron runs. Between runs the
// two hash states are saved to D1 and restored in the next run, which then
// continues the download from the saved byte offset (HTTP Range).
//
// @noble/hashes has no public API for exporting a hash's state, so this
// reads and writes its internal fields:
//   Keccak (SHA3-256): state (200-byte Uint8Array), pos
//   SHA-256 (HashMD):  S (Int32Array(8)), buffer (64 bytes), length, pos
// A self-test (split, save, restore, finish == one-shot) runs before first
// use; if a noble upgrade changes these internals the test fails and the
// verifier stops resuming files instead of producing wrong hashes.

import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';

const STATE_VERSION = 1;

interface SavedState {
  v: number;
  k: string; // Keccak state, hex
  kp: number; // Keccak pos
  s: number[]; // SHA-256 chaining value (8 x int32)
  b: string; // SHA-256 pending block bytes (buffer[0..pos)), hex
  bl: number; // SHA-256 total length processed
}

function hex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}

function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export interface DualHasher {
  update(chunk: Uint8Array): void;
  /** Serialized state; valid for exactly the bytes fed so far. */
  save(): string;
  digest(): { sha3: string; sha2: string };
}

function internals(h3: any, h2: any) {
  if (!(h3.state instanceof Uint8Array) || h3.state.length !== 200 || typeof h3.pos !== 'number' || h3.finished) {
    throw new Error('unexpected SHA3 internals');
  }
  if (!(h2.S instanceof Int32Array) || h2.S.length !== 8 || !(h2.buffer instanceof Uint8Array) || h2.buffer.length !== 64
      || typeof h2.length !== 'number' || typeof h2.pos !== 'number' || h2.finished) {
    throw new Error('unexpected SHA-256 internals');
  }
}

function make(saved?: string): DualHasher {
  const h3: any = sha3_256.create();
  const h2: any = sha256.create();
  internals(h3, h2);
  if (saved) {
    const st = JSON.parse(saved) as SavedState;
    if (st.v !== STATE_VERSION) throw new Error(`unknown hash state version ${st.v}`);
    const k = unhex(st.k);
    const b = unhex(st.b);
    if (k.length !== 200 || st.s.length !== 8 || b.length >= 64) throw new Error('corrupt hash state');
    h3.state.set(k); // state32 / stateI32 are views of the same buffer
    h3.pos = st.kp;
    h2.S.set(st.s);
    h2.buffer.fill(0);
    h2.buffer.set(b);
    h2.pos = b.length;
    h2.length = st.bl;
  }
  return {
    update(chunk) {
      h3.update(chunk);
      h2.update(chunk);
    },
    save() {
      internals(h3, h2);
      const st: SavedState = {
        v: STATE_VERSION,
        k: hex(h3.state),
        kp: h3.pos,
        s: Array.from(h2.S as Int32Array),
        b: hex((h2.buffer as Uint8Array).subarray(0, h2.pos)),
        bl: h2.length,
      };
      return JSON.stringify(st);
    },
    digest() {
      return { sha3: hex(h3.digest()), sha2: hex(h2.digest()) };
    },
  };
}

let selfTest: boolean | null = null;

/** True when save/restore reproduces one-shot hashes on this noble version. */
export function resumableHashingWorks(): boolean {
  if (selfTest !== null) return selfTest;
  try {
    const data = new Uint8Array(1000);
    for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 255;
    // split points off block boundaries for both hashes (136 and 64 bytes)
    let h = make();
    h.update(data.subarray(0, 333));
    h = make(h.save());
    h.update(data.subarray(333, 777));
    h = make(h.save());
    h.update(data.subarray(777));
    const got = h.digest();
    selfTest = got.sha3 === hex(sha3_256(data)) && got.sha2 === hex(sha256(data));
  } catch {
    selfTest = false;
  }
  return selfTest;
}

/** A fresh hasher, or one restored from save(). Throws if resuming is unsupported. */
export function createDualHasher(saved?: string | null): DualHasher {
  if (saved && !resumableHashingWorks()) throw new Error('resumable hashing is unavailable on this @noble/hashes version');
  return make(saved ?? undefined);
}
