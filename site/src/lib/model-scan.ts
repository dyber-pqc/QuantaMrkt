// Streaming safety scan for model files.
//
// FileScanner is fed every chunk of a file as it is downloaded (while the
// file is being hashed) and keeps only what it needs: the head of the file,
// pickle entries inside zip archives, and the tail for the zip central
// directory. It reports a format, a status and findings:
//
//   clean           the format cannot run code, or every pickle import is
//                   on the allowlist of known-safe tensor rebuilders
//   suspicious      imports outside the allowlist, malformed data, or code
//                   that needs trust_remote_code
//   unsafe          imports that can run code (os, subprocess, eval, ...)
//   not_scanned     a format this scanner does not inspect
//   not_applicable  not model weights (text, tokenizer, images, ...)
//
// The pickle checks follow the approach of picklescan/modelscan: walk the
// opcodes, collect every GLOBAL / STACK_GLOBAL / INST import, and classify
// the imported names. It never unpickles anything.

export type ScanStatus = 'clean' | 'suspicious' | 'unsafe' | 'not_scanned' | 'not_applicable';

export interface ScanResult {
  format: string;
  status: ScanStatus;
  findings: string[];
  /** The model needs trust_remote_code (config auto_map or .py files). */
  customCode: boolean;
}

export const SCANNER_VERSION = 'quantamrkt-scan/1';

const MB = 1024 * 1024;
const PICKLE_LIMIT = 64 * MB; // max pickle bytes inspected per file
const TEXT_LIMIT = 4 * MB; // config.json etc.
const TAIL_LIMIT = 8 * MB; // zip central directory

// ---------------------------------------------------------------------------
// Import classification
// ---------------------------------------------------------------------------

const UNSAFE_MODULES = new Set([
  'os', 'posix', 'nt', 'subprocess', 'sys', 'socket', 'shutil', 'runpy', 'pty', 'commands',
  'webbrowser', 'httplib', 'http', 'urllib', 'urllib2', 'requests', 'aiohttp', 'pip', 'ctypes',
  'importlib', 'code', 'codeop', 'bdb', 'pdb', 'timeit', 'marshal', 'pickle', '_pickle', 'dill',
  'cloudpickle', 'types', 'asyncio', 'multiprocessing', 'signal', 'tempfile', 'glob', 'pathlib',
  'platform', 'ftplib', 'smtplib', 'telnetlib', 'zipimport', 'site',
]);
const UNSAFE_BUILTINS = new Set([
  'eval', 'exec', 'execfile', 'compile', 'open', '__import__', 'getattr', 'setattr', 'delattr',
  'globals', 'locals', 'vars', 'input', 'breakpoint', 'apply', 'file', 'reload', 'memoryview',
]);
const UNSAFE_EXACT = new Set([
  'operator.attrgetter', 'operator.methodcaller', 'functools.reduce',
  'numpy.testing._private.utils.runstring', 'torch.hub.load', 'torch.load', 'torch.storage._load_from_bytes',
  'torch.serialization.load', 'torch._inductor.codecache.compile_file',
]);
const SAFE_BUILTINS = new Set([
  'set', 'frozenset', 'dict', 'list', 'tuple', 'bytearray', 'bytes', 'slice', 'complex', 'range',
  'int', 'float', 'str', 'bool', 'object',
]);
const SAFE_EXACT = new Set([
  'collections.OrderedDict', 'collections.defaultdict', 'collections.Counter', 'collections.deque',
  '_codecs.encode', 'copy_reg._reconstructor', 'copyreg._reconstructor', 'copyreg.__newobj__',
  'argparse.Namespace', 'torch.device', 'torch.Size', 'torch.nn.parameter.Parameter',
  'torch._tensor._rebuild_from_type_v2', 'torch.storage.UntypedStorage', 'torch.storage.TypedStorage',
  'numpy.ndarray', 'numpy.dtype', 'numpy.core.multiarray._reconstruct', 'numpy._core.multiarray._reconstruct',
  'numpy.core.multiarray.scalar', 'numpy._core.multiarray.scalar',
]);
const SAFE_PATTERNS = [
  /^torch\._utils\._rebuild_[a-z0-9_]+$/,
  /^torch\.(cuda\.)?[A-Za-z0-9]*Storage$/,
  /^torch\.(float|half|double|bfloat|int|uint|long|short|bool|complex|cfloat|cdouble|qint|quint|float8)[a-z0-9_]*$/,
  /^numpy\.dtypes\.[A-Za-z0-9]+DType$/,
];

export function classifyImport(module: string, name: string): 'safe' | 'unsafe' | 'unknown' {
  const full = `${module}.${name}`;
  const root = module.split('.')[0];
  if (UNSAFE_EXACT.has(full)) return 'unsafe';
  if (module === 'builtins' || module === '__builtin__' || module === '__builtins__') {
    if (UNSAFE_BUILTINS.has(name)) return 'unsafe';
    return SAFE_BUILTINS.has(name) ? 'safe' : 'unknown';
  }
  if (UNSAFE_MODULES.has(root)) return 'unsafe';
  if (SAFE_EXACT.has(full) || SAFE_PATTERNS.some((p) => p.test(full))) return 'safe';
  return 'unknown';
}

// ---------------------------------------------------------------------------
// Pickle opcode walker
// ---------------------------------------------------------------------------

// Opcodes with no argument
const NOARG = new Set(
  '(.012NRabd}el]ostu)Q'.split('').map((c) => c.charCodeAt(0)).concat(
    [0x81, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x97, 0x98],
  ),
);
// Opcodes with a fixed-size argument
const FIXED: Record<number, number> = {
  0x4a: 4, 0x4b: 1, 0x4d: 2, 0x47: 8, // J K M G
  0x68: 1, 0x6a: 4, 0x71: 1, 0x72: 4, // h j q r
  0x80: 1, 0x82: 1, 0x83: 2, 0x84: 4, 0x95: 8, // PROTO EXT1 EXT2 EXT4 FRAME
};
// Opcodes followed by a length prefix of this many bytes, then the data
const LENGTH_PREFIXED: Record<number, number> = {
  0x54: 4, 0x55: 1, 0x58: 4, 0x8c: 1, 0x8d: 8, // T U X SHORT_BINUNICODE BINUNICODE8
  0x42: 4, 0x43: 1, 0x8e: 8, 0x96: 8, 0x8a: 1, 0x8b: 4, // B C BINBYTES8 BYTEARRAY8 LONG1 LONG4
};
const STRING_OPS = new Set([0x54, 0x55, 0x58, 0x8c, 0x8d]);
// Newline-terminated text argument (one line)
const ONE_LINE = new Set('ILFSVPgp'.split('').map((c) => c.charCodeAt(0)));
// Two lines: module, name
const TWO_LINES = new Set([0x63, 0x69]); // c GLOBAL, i INST

const STOP = 0x2e;
const utf8 = new TextDecoder('utf-8', { fatal: false });
const latin1 = new TextDecoder('latin1');

function readUint(b: Uint8Array, at: number, n: number): number {
  let v = 0;
  for (let i = n - 1; i >= 0; i--) v = v * 256 + b[at + i];
  return v;
}

export interface PickleScan {
  imports: { module: string; name: string }[];
  pickles: number;
  error?: string;
}

/** Walk up to `maxPickles` consecutive pickles in `buf`, collecting imports. */
export function scanPickles(buf: Uint8Array, maxPickles = 1): PickleScan {
  const imports: { module: string; name: string }[] = [];
  let pos = 0;
  let pickles = 0;

  while (pos < buf.length && pickles < maxPickles) {
    const strings: string[] = [];
    const memo = new Map<number, string>();
    let lastString: string | null = null;
    let memoCounter = 0;
    let stopped = false;

    const line = (): string => {
      const end = buf.indexOf(0x0a, pos);
      if (end < 0) throw new Error('unterminated text argument');
      const s = latin1.decode(buf.subarray(pos, end));
      pos = end + 1;
      return s;
    };
    const need = (n: number) => {
      if (pos + n > buf.length) throw new Error('truncated pickle');
    };

    try {
      while (!stopped) {
        need(1);
        const op = buf[pos++];
        let pushed: string | null = null;

        if (op === STOP) {
          stopped = true;
        } else if (NOARG.has(op)) {
          if (op === 0x93) {
            // STACK_GLOBAL: module and name are the two most recent strings
            const name = strings[strings.length - 1];
            const module = strings[strings.length - 2];
            imports.push({ module: module ?? '(unknown)', name: name ?? '(unknown)' });
          } else if (op === 0x94) {
            if (lastString !== null) memo.set(memoCounter, lastString);
            memoCounter++;
            pushed = lastString; // MEMOIZE leaves the stack unchanged
          }
        } else if (op in FIXED) {
          const n = FIXED[op];
          need(n);
          if (op === 0x68 || op === 0x6a) {
            // BINGET / LONG_BINGET
            const v = memo.get(readUint(buf, pos, n));
            if (v !== undefined) {
              strings.push(v);
              pushed = v;
            }
          } else if (op === 0x71 || op === 0x72) {
            // BINPUT / LONG_BINPUT
            if (lastString !== null) memo.set(readUint(buf, pos, n), lastString);
            pushed = lastString;
          }
          pos += n;
        } else if (op in LENGTH_PREFIXED) {
          const n = LENGTH_PREFIXED[op];
          need(n);
          const len = readUint(buf, pos, n);
          pos += n;
          need(len);
          if (STRING_OPS.has(op)) {
            const s = (op === 0x54 || op === 0x55 ? latin1 : utf8).decode(buf.subarray(pos, pos + len));
            strings.push(s);
            pushed = s;
          }
          pos += len;
        } else if (ONE_LINE.has(op)) {
          const arg = line();
          if (op === 0x53 || op === 0x56) {
            // STRING (quoted repr) / UNICODE
            const s = op === 0x53 ? arg.replace(/^(['"])(.*)\1$/s, '$2') : arg;
            strings.push(s);
            pushed = s;
          } else if (op === 0x67) {
            const v = memo.get(Number(arg));
            if (v !== undefined) {
              strings.push(v);
              pushed = v;
            }
          } else if (op === 0x70) {
            if (lastString !== null) memo.set(Number(arg), lastString);
            pushed = lastString;
          }
        } else if (TWO_LINES.has(op)) {
          const module = line();
          const name = line();
          imports.push({ module, name });
        } else {
          throw new Error(`unknown opcode 0x${op.toString(16)} at byte ${pos - 1}`);
        }
        lastString = pushed;
      }
      pickles++;
    } catch (err: any) {
      // Data after the last complete pickle (e.g. raw tensor bytes in the
      // legacy torch format) is not an error once at least one pickle parsed.
      if (pickles === 0) return { imports, pickles, error: err.message };
      break;
    }
  }
  return { imports, pickles };
}

function classifyImports(imports: { module: string; name: string }[], where: string, findings: string[]): ScanStatus {
  let status: ScanStatus = 'clean';
  const unknown = new Set<string>();
  for (const { module, name } of imports) {
    const c = classifyImport(module, name);
    if (c === 'unsafe') {
      findings.push(`${where}: imports ${module}.${name}, which can run code`);
      status = 'unsafe';
    } else if (c === 'unknown') {
      unknown.add(`${module}.${name}`);
    }
  }
  if (unknown.size > 0) {
    const list = [...unknown].slice(0, 10).join(', ');
    findings.push(`${where}: imports outside the safe list (${list}${unknown.size > 10 ? ', ...' : ''})`);
    if (status === 'clean') status = 'suspicious';
  }
  return status;
}

const RANK: Record<ScanStatus, number> = { not_applicable: 0, clean: 1, not_scanned: 2, suspicious: 3, unsafe: 4 };
export function worstStatus(a: ScanStatus, b: ScanStatus): ScanStatus {
  return RANK[a] >= RANK[b] ? a : b;
}

// ---------------------------------------------------------------------------
// Streaming zip walker (local headers) + central directory cross-check
// ---------------------------------------------------------------------------

interface ZipEntry {
  name: string;
  offset: number; // local header offset
  method: number;
  compSize: number;
  data?: Uint8Array; // captured bytes (compressed form)
}

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;

class ZipWalker {
  entries: ZipEntry[] = [];
  error: string | null = null;
  private queue: Uint8Array[] = [];
  private queued = 0;
  private offset = 0; // absolute offset of queue[0][0]
  private state: 'header' | 'names' | 'data' | 'done' = 'header';
  private current: ZipEntry | null = null;
  private nameLen = 0;
  private extraLen = 0;
  private remaining = 0;
  private capture: Uint8Array[] | null = null;
  private captured = 0;

  constructor(private wants: (name: string) => number) {}

  feed(chunk: Uint8Array) {
    if (this.state === 'done' || this.error) return;
    this.queue.push(chunk);
    this.queued += chunk.length;
    this.pump();
  }

  private take(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let filled = 0;
    while (filled < n) {
      const head = this.queue[0];
      const k = Math.min(n - filled, head.length);
      out.set(head.subarray(0, k), filled);
      filled += k;
      if (k === head.length) this.queue.shift();
      else this.queue[0] = head.subarray(k);
    }
    this.queued -= n;
    this.offset += n;
    return out;
  }

  private pump() {
    for (;;) {
      if (this.state === 'header') {
        if (this.queued < 4) return;
        const sigBytes = this.take(4);
        const sig = readUint(sigBytes, 0, 4);
        if (sig !== SIG_LOCAL) {
          this.state = 'done'; // central directory (or end) reached
          this.queue = [];
          this.queued = 0;
          return;
        }
        if (this.queued < 26) {
          // put the signature back and wait for the full header
          this.queue.unshift(sigBytes);
          this.queued += 4;
          this.offset -= 4;
          return;
        }
        const h = this.take(26);
        const flags = readUint(h, 2, 2);
        const method = readUint(h, 4, 2);
        const compSize = readUint(h, 14, 4);
        this.nameLen = readUint(h, 22, 2);
        this.extraLen = readUint(h, 24, 2);
        if (flags & 0x08 && compSize === 0) {
          this.error = 'zip entry uses a data descriptor; cannot walk the archive';
          this.state = 'done';
          return;
        }
        this.current = { name: '', offset: this.offset - 30, method, compSize };
        this.state = 'names';
      } else if (this.state === 'names') {
        if (this.queued < this.nameLen + this.extraLen) return;
        const nm = this.take(this.nameLen);
        const extra = this.take(this.extraLen);
        const entry = this.current!;
        entry.name = utf8.decode(nm);
        if (entry.compSize === 0xffffffff) {
          // zip64: local extra field 0x0001 holds uncompressed then compressed size
          let p = 0;
          while (p + 4 <= extra.length) {
            const id = readUint(extra, p, 2);
            const size = readUint(extra, p + 2, 2);
            if (id === 0x0001 && size >= 16) entry.compSize = readUint(extra, p + 12, 8);
            p += 4 + size;
          }
        }
        this.entries.push(entry);
        this.remaining = entry.compSize;
        const want = Math.min(this.wants(entry.name), entry.compSize);
        this.capture = want > 0 ? [] : null;
        this.captured = 0;
        this.state = 'data';
      } else if (this.state === 'data') {
        if (this.remaining === 0) {
          if (this.capture) this.current!.data = concat(this.capture, this.captured);
          this.capture = null;
          this.state = 'header';
          continue;
        }
        if (this.queued === 0) return;
        const n = Math.min(this.remaining, this.queued);
        const want = this.capture ? Math.min(this.wants(this.current!.name), this.current!.compSize) : 0;
        if (this.capture && this.captured < want) {
          const part = this.take(n);
          const keep = Math.min(part.length, want - this.captured);
          this.capture.push(part.subarray(0, keep));
          this.captured += keep;
        } else {
          // skip without copying
          let left = n;
          while (left > 0) {
            const head = this.queue[0];
            const k = Math.min(left, head.length);
            if (k === head.length) this.queue.shift();
            else this.queue[0] = head.subarray(k);
            left -= k;
          }
          this.queued -= n;
          this.offset += n;
        }
        this.remaining -= n;
      } else {
        return;
      }
    }
  }
}

function concat(parts: Uint8Array[], total?: number): Uint8Array {
  const len = total ?? parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p.subarray(0, Math.min(p.length, len - o)), o);
    o += p.length;
    if (o >= len) break;
  }
  return out;
}

/** Central directory entries (name -> local header offset) from the file tail. */
interface CentralEntry {
  name: string;
  offset: number;
  method: number;
  compSize: number;
}

function readCentralDirectory(tail: Uint8Array, tailStart: number): CentralEntry[] | string {
  let eocd = -1;
  for (let i = tail.length - 22; i >= Math.max(0, tail.length - 22 - 65535); i--) {
    if (readUint(tail, i, 4) === SIG_EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return 'no end-of-central-directory record';
  let count = readUint(tail, eocd + 10, 2);
  let cdOffset = readUint(tail, eocd + 16, 4);
  if (cdOffset === 0xffffffff || count === 0xffff) {
    const loc = eocd - 20;
    if (loc < 0 || readUint(tail, loc, 4) !== SIG_ZIP64_LOCATOR) return 'zip64 locator missing';
    const z64 = readUint(tail, loc + 8, 8) - tailStart;
    if (z64 < 0 || readUint(tail, z64, 4) !== SIG_ZIP64_EOCD) return 'zip64 record outside the inspected tail';
    count = readUint(tail, z64 + 32, 8);
    cdOffset = readUint(tail, z64 + 48, 8);
  }
  let p = cdOffset - tailStart;
  if (p < 0) return 'central directory outside the inspected tail';
  const out: CentralEntry[] = [];
  for (let i = 0; i < count; i++) {
    if (p + 46 > tail.length || readUint(tail, p, 4) !== SIG_CENTRAL) return 'malformed central directory';
    const nameLen = readUint(tail, p + 28, 2);
    const extraLen = readUint(tail, p + 30, 2);
    const commentLen = readUint(tail, p + 32, 2);
    let offset = readUint(tail, p + 42, 4);
    const method = readUint(tail, p + 10, 2);
    const uncomp = readUint(tail, p + 24, 4);
    const comp = readUint(tail, p + 20, 4);
    let compSize = comp;
    const name = utf8.decode(tail.subarray(p + 46, p + 46 + nameLen));
    if (offset === 0xffffffff || comp === 0xffffffff) {
      const extra = tail.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
      let q = 0;
      while (q + 4 <= extra.length) {
        const id = readUint(extra, q, 2);
        const size = readUint(extra, q + 2, 2);
        if (id === 0x0001) {
          let r = q + 4;
          if (uncomp === 0xffffffff) r += 8;
          if (comp === 0xffffffff) {
            compSize = readUint(extra, r, 8);
            r += 8;
          }
          if (offset === 0xffffffff) offset = readUint(extra, r, 8);
        }
        q += 4 + size;
      }
    }
    out.push({ name, offset, method, compSize });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

async function inflateRaw(data: Uint8Array, limit: number): Promise<Uint8Array> {
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    total += value.length;
    if (total > limit) {
      await reader.cancel();
      break;
    }
  }
  return concat(parts, Math.min(total, limit));
}

// ---------------------------------------------------------------------------
// Per-file scanner
// ---------------------------------------------------------------------------

const WEIGHT_EXT_NOT_SCANNED: Record<string, string> = {
  onnx: 'onnx', tflite: 'tflite', pb: 'tensorflow', h5: 'hdf5', hdf5: 'hdf5', msgpack: 'flax-msgpack',
  ot: 'tch', mlmodel: 'coreml', engine: 'tensorrt', plan: 'tensorrt', nemo: 'nemo', llamafile: 'llamafile',
};
const PICKLE_EXT = new Set(['bin', 'pt', 'pth', 'ckpt', 'pkl', 'pickle', 'joblib', 'mar', 'th']);

/** Bytes of a zip entry the scanner needs (0 = skip it). */
function zipWants(name: string): number {
  const n = name.toLowerCase();
  if (n.endsWith('.pkl')) return PICKLE_LIMIT;
  if (n.endsWith('.npy')) return 4096;
  if (n.endsWith('config.json')) return TEXT_LIMIT;
  return 0;
}

/** Reads bytes [start, end] (inclusive) of the file being scanned. */
export type RangeReader = (start: number, end: number) => Promise<Uint8Array>;

/** Most zip entries a range scan reads (each costs two requests). */
const MAX_RANGE_ENTRIES = 40;

interface ScanEntry {
  name: string;
  method: number;
  compSize: number;
  data?: Uint8Array;
}

export class FileScanner {
  private ext: string;
  private head: Uint8Array[] = [];
  private headLen = 0;
  private headLimit = 64 * 1024; // grows once the format is known
  private kind: 'unknown' | 'zip' | 'other' = 'unknown';
  private zip: ZipWalker | null = null;
  private tail: Uint8Array[] = [];
  private tailLen = 0;
  private seen = 0;

  private prefixOnly: boolean;
  private totalSize: number;

  /**
   * Streaming mode (default): feed() the whole file.
   * Prefix mode (opts.totalSize): feed() only the start of the file (at
   * least 64 MB, or all of it); finish(readRange) reads what else it needs,
   * a zip's central directory and pickle entries, with range requests.
   * Used for files hashed across several runs.
   */
  constructor(private filename: string, private size: number, opts: { totalSize?: number } = {}) {
    this.prefixOnly = opts.totalSize !== undefined;
    this.totalSize = opts.totalSize ?? 0;
    const base = filename.split('/').pop() ?? filename;
    this.ext = base.includes('.') ? base.split('.').pop()!.toLowerCase() : '';
    if (base === 'config.json' || this.ext === 'py') this.headLimit = TEXT_LIMIT;
  }

  feed(chunk: Uint8Array) {
    if (this.kind === 'unknown' && this.seen + chunk.length >= 4) {
      const first = this.seen === 0 ? chunk : concat([...this.head, chunk]);
      const isZip = readUint(first, 0, 4) === SIG_LOCAL;
      this.kind = isZip ? 'zip' : 'other';
      if (isZip) {
        if (!this.prefixOnly) {
          this.zip = new ZipWalker(zipWants);
          for (const h of this.head) this.zip.feed(h);
        }
      } else if (first[0] === 0x80 || PICKLE_EXT.has(this.ext)) {
        this.headLimit = PICKLE_LIMIT;
      } else if (this.ext === 'safetensors') {
        this.headLimit = 32 * MB;
      }
    }

    if (this.headLen < this.headLimit) {
      const keep = chunk.subarray(0, this.headLimit - this.headLen);
      this.head.push(keep);
      this.headLen += keep.length;
    }
    if (this.kind === 'zip' && this.zip) {
      this.zip.feed(chunk);
      this.tail.push(chunk);
      this.tailLen += chunk.length;
      while (this.tail.length > 1 && this.tailLen - this.tail[0].length >= TAIL_LIMIT) {
        this.tailLen -= this.tail.shift()!.length;
      }
    }
    this.seen += chunk.length;
  }

  async finish(readRange?: RangeReader): Promise<ScanResult> {
    const findings: string[] = [];
    // file size: everything fed, or (prefix mode) the size the server reported
    const total = this.prefixOnly ? this.totalSize : this.seen;
    const head = concat(this.head, this.headLen);
    const base = (this.filename.split('/').pop() ?? '').toLowerCase();
    const result = (format: string, status: ScanStatus, customCode = false): ScanResult => ({
      format, status, findings, customCode,
    });

    if (this.ext === 'py') {
      findings.push('Python source in the repository: loading it needs trust_remote_code');
      return result('python', 'suspicious', true);
    }
    if (base === 'config.json') {
      try {
        const cfg = JSON.parse(utf8.decode(head));
        if (cfg && typeof cfg === 'object' && cfg.auto_map) {
          findings.push('config.json has auto_map: the model runs custom code (trust_remote_code)');
          return result('json', 'suspicious', true);
        }
      } catch {
        // not JSON we can read; nothing to report
      }
      return result('json', 'not_applicable');
    }

    if (this.kind === 'zip') {
      if (!this.prefixOnly) return this.finishZip(findings, result);
      if (!readRange) {
        findings.push('large zip archive: no range reader to inspect its entries');
        return result('zip', 'not_scanned');
      }
      return this.finishZipByRanges(readRange, total, findings, result);
    }

    // Compiled Core ML bundles (.mlmodelc / .mlpackage): no Python code path
    if (/\.(mlmodelc|mlpackage)\//i.test(this.filename)) return result('coreml', 'not_scanned');

    // safetensors: 8-byte little-endian header length, then a JSON header
    if (this.ext === 'safetensors') {
      if (head.length < 8) return (findings.push('file too short for safetensors'), result('safetensors', 'suspicious'));
      const n = readUint(head, 0, 8);
      if (n > 32 * MB || 8 + n > total) {
        findings.push(`implausible safetensors header length ${n}`);
        return result('safetensors', 'suspicious');
      }
      try {
        const header = JSON.parse(utf8.decode(head.subarray(8, 8 + n)));
        const dataLen = total - 8 - n;
        let maxEnd = 0;
        for (const [k, v] of Object.entries<any>(header)) {
          if (k === '__metadata__') continue;
          const off = v?.data_offsets;
          if (!Array.isArray(off) || off.length !== 2 || off[0] > off[1] || off[1] > dataLen) {
            findings.push(`tensor ${k} has invalid data offsets`);
            return result('safetensors', 'suspicious');
          }
          maxEnd = Math.max(maxEnd, off[1]);
        }
        if (maxEnd !== dataLen) findings.push(`header covers ${maxEnd} of ${dataLen} data bytes`);
        return result('safetensors', findings.length ? 'suspicious' : 'clean');
      } catch {
        findings.push('safetensors header is not valid JSON');
        return result('safetensors', 'suspicious');
      }
    }

    const magic = latin1.decode(head.subarray(0, 4));
    if (magic === 'GGUF') return result('gguf', 'clean');
    if (['lmgg', 'tjgg', 'fmgg', 'algg'].includes(magic)) return result('ggml', 'clean');

    if (this.ext === 'npy') return this.checkNpy(head, 'file', findings, result);

    if (head[0] === 0x80 || ['pkl', 'pickle', 'joblib'].includes(this.ext)) {
      // Plain pickle, or the legacy (pre-zip) torch format: a few pickles
      // followed by raw tensor data.
      const scan = scanPickles(head, 5);
      if (scan.error) {
        if (head[0] !== 0x80 && !['pkl', 'pickle', 'joblib'].includes(this.ext)) {
          findings.push(`unrecognised binary format (.${this.ext})`);
          return result('unknown', 'not_scanned');
        }
        findings.push(`pickle could not be parsed: ${scan.error}`);
        return result('pickle', 'suspicious');
      }
      if (total > PICKLE_LIMIT && scan.pickles < 2) findings.push('pickle larger than the scanned limit');
      const status = classifyImports(scan.imports, 'pickle', findings);
      return result('pickle', status);
    }

    if (this.ext in WEIGHT_EXT_NOT_SCANNED) {
      if (this.ext === 'h5' || this.ext === 'hdf5') findings.push('HDF5 Keras files can embed Lambda layer code; not inspected');
      return result(WEIGHT_EXT_NOT_SCANNED[this.ext], 'not_scanned');
    }
    if (PICKLE_EXT.has(this.ext)) {
      findings.push(`unrecognised binary format (.${this.ext})`);
      return result('unknown', 'not_scanned');
    }
    return result(this.ext || 'file', 'not_applicable');
  }

  private checkNpy(
    data: Uint8Array,
    where: string,
    findings: string[],
    result: (f: string, s: ScanStatus) => ScanResult,
  ): ScanResult {
    const NPY_MAGIC = [0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59]; // NUMPY
    if (data.length < 10 || NPY_MAGIC.some((b, i) => data[i] !== b)) {
      findings.push(`${where}: not a valid .npy header`);
      return result('npy', 'suspicious');
    }
    const header = latin1.decode(data.subarray(10, Math.min(data.length, 4096)));
    if (/'descr':\s*'\|?O'/.test(header) || /'descr':\s*\[/.test(header) && /'O'/.test(header)) {
      findings.push(`${where}: object array, which is stored as a pickle`);
      return result('npy', 'suspicious');
    }
    return result('npy', 'clean');
  }

  private async finishZip(
    findings: string[],
    result: (f: string, s: ScanStatus, c?: boolean) => ScanResult,
  ): Promise<ScanResult> {
    const zip = this.zip!;
    if (zip.error) {
      findings.push(zip.error);
      return result('zip', 'not_scanned');
    }
    let status: ScanStatus = 'clean';

    // Every pickle the central directory points to must be one we scanned
    const tail = concat(this.tail, this.tailLen);
    const cd = readCentralDirectory(tail, this.seen - this.tailLen);
    const scannedOffsets = new Set(zip.entries.map((e) => e.offset));
    if (typeof cd === 'string') {
      findings.push(`zip central directory: ${cd}`);
      status = worstStatus(status, 'suspicious');
    } else {
      for (const e of cd) {
        if (!scannedOffsets.has(e.offset)) {
          findings.push(`central directory entry ${e.name} does not match any local entry`);
          status = worstStatus(status, 'suspicious');
        }
      }
    }

    return this.scanZipEntries(zip.entries, status, findings, result);
  }

  /**
   * Zip scan from the central directory, for files fed in prefix mode.
   * Loaders (torch.load, numpy, Keras) find entries through the central
   * directory, so each entry the scanner wants is read at the offset the
   * directory gives, and its local header must name the same file. Unlike
   * the streaming walk, entries no loader looks at are not cross-checked.
   */
  private async finishZipByRanges(
    readRange: RangeReader,
    total: number,
    findings: string[],
    result: (f: string, s: ScanStatus, c?: boolean) => ScanResult,
  ): Promise<ScanResult> {
    const fail = (msg: string) => {
      findings.push(msg);
      return result('zip', 'not_scanned');
    };
    let cd: CentralEntry[] | string;
    try {
      const tailStart = Math.max(0, total - TAIL_LIMIT);
      cd = readCentralDirectory(await readRange(tailStart, total - 1), tailStart);
    } catch (err: any) {
      return fail(`zip central directory could not be read: ${err.message}`);
    }
    if (typeof cd === 'string') {
      findings.push(`zip central directory: ${cd}`);
      return result('zip', 'suspicious');
    }
    let status: ScanStatus = 'clean';
    const wanted = cd.filter((e) => zipWants(e.name) > 0);
    if (wanted.length > MAX_RANGE_ENTRIES) {
      findings.push(`${wanted.length} entries to inspect; only the first ${MAX_RANGE_ENTRIES} were read`);
      status = 'not_scanned';
    }
    const entries: ScanEntry[] = [];
    try {
      for (const e of wanted.slice(0, MAX_RANGE_ENTRIES)) {
        if (e.offset + 30 > total) {
          findings.push(`${e.name}: central directory offset is past the end of the file`);
          status = worstStatus(status, 'suspicious');
          continue;
        }
        const h = await readRange(e.offset, e.offset + 29);
        if (readUint(h, 0, 4) !== SIG_LOCAL) {
          findings.push(`${e.name}: no local header at the offset the central directory gives`);
          status = worstStatus(status, 'suspicious');
          continue;
        }
        const nameLen = readUint(h, 26, 2);
        const extraLen = readUint(h, 28, 2);
        const take = Math.min(e.compSize, zipWants(e.name));
        const body = await readRange(e.offset + 30, e.offset + 30 + nameLen + extraLen + Math.max(take, 1) - 1);
        const localName = utf8.decode(body.subarray(0, nameLen));
        if (localName !== e.name) {
          findings.push(`central directory entry ${e.name} points at a local entry named ${localName}`);
          status = worstStatus(status, 'suspicious');
          continue;
        }
        const data = body.subarray(nameLen + extraLen, nameLen + extraLen + take);
        entries.push({ name: e.name, method: e.method, compSize: e.compSize, data });
      }
    } catch (err: any) {
      return fail(`zip entries could not be read: ${err.message}`);
    }
    return this.scanZipEntries(entries, status, findings, result);
  }

  private async scanZipEntries(
    entries: ScanEntry[],
    status: ScanStatus,
    findings: string[],
    result: (f: string, s: ScanStatus, c?: boolean) => ScanResult,
  ): Promise<ScanResult> {
    const isKeras = this.ext === 'keras';
    const isNpz = this.ext === 'npz';
    const format = isKeras ? 'keras' : isNpz ? 'npz' : 'torch-zip';
    let customCode = false;
    let pickles = 0;
    for (const entry of entries) {
      if (!entry.data) continue;
      let data = entry.data;
      if (entry.method === 8) data = await inflateRaw(data, PICKLE_LIMIT);
      else if (entry.method !== 0) {
        findings.push(`${entry.name}: unsupported compression method ${entry.method}`);
        status = worstStatus(status, 'not_scanned');
        continue;
      }
      const lower = entry.name.toLowerCase();
      if (lower.endsWith('.pkl')) {
        pickles++;
        if (entry.compSize > PICKLE_LIMIT) {
          findings.push(`${entry.name}: pickle larger than the scanned limit`);
          status = worstStatus(status, 'not_scanned');
        }
        const scan = scanPickles(data, 1);
        if (scan.error) {
          findings.push(`${entry.name}: pickle could not be parsed: ${scan.error}`);
          status = worstStatus(status, 'suspicious');
        } else {
          status = worstStatus(status, classifyImports(scan.imports, entry.name, findings));
        }
      } else if (lower.endsWith('.npy')) {
        status = worstStatus(status, this.checkNpy(data, entry.name, findings, (_f, s) => ({ format, status: s, findings, customCode: false })).status);
      } else if (lower.endsWith('config.json') && isKeras) {
        const text = utf8.decode(data);
        if (/"class_name"\s*:\s*"Lambda"/.test(text)) {
          findings.push('Keras config contains a Lambda layer (arbitrary Python code)');
          status = worstStatus(status, 'unsafe');
          customCode = true;
        }
      }
    }
    if (format === 'torch-zip' && pickles === 0) {
      findings.push('zip archive without a pickle; not a PyTorch checkpoint');
      status = worstStatus(status, 'not_scanned');
    }
    return result(format, status, customCode);
  }
}
