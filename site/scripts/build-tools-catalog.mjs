// Builds src/data/tools-catalog.json from the monorepo's tools/ directory:
// package metadata (pyproject.toml), the README rendered to HTML, examples,
// the public Python API, test counts and the GitHub Action definition.
// Runs before every build (npm run build); the output is committed so a
// build without the tools/ directory still works.
//
//   node scripts/build-tools-catalog.mjs

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Marked } from 'marked';

const SITE = join(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = join(SITE, '..');
const TOOLS = join(REPO, 'tools');
const OUT = join(SITE, 'src', 'data', 'tools-catalog.json');
const GITHUB = 'https://github.com/dyber-pqc/QuantaMrkt';
const BRANCH = 'main';

if (!existsSync(TOOLS)) {
  console.log(`tools catalog: ${TOOLS} not found, keeping the committed catalog`);
  process.exit(0);
}

const read = (p) => readFileSync(p, 'utf8').replace(/\r\n/g, '\n');

// ---- pyproject.toml (the subset these files use) ----

function parseToml(text) {
  const out = {};
  let table = out;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;
    const header = line.match(/^\[([^\]]+)\]$/);
    if (header) {
      table = out;
      for (const part of header[1].split('.')) table = table[part] ??= {};
      continue;
    }
    const kv = line.match(/^("?[\w.-]+"?)\s*=\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1].replace(/"/g, '');
    let value = kv[2];
    // multi-line arrays
    if (value.startsWith('[') && !balanced(value)) {
      while (i + 1 < lines.length && !balanced(value)) value += '\n' + lines[++i];
    }
    table[key] = parseValue(value.trim());
  }
  return out;
}

function balanced(s) {
  let depth = 0, str = null;
  for (const ch of s) {
    if (str) { if (ch === str) str = null; continue; }
    if (ch === '"' || ch === "'") str = ch;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
  }
  return depth === 0;
}

function parseValue(v) {
  v = v.replace(/\s+#[^"'\]]*$/, '');
  if (v.startsWith('"') || v.startsWith("'")) return v.slice(1, v.lastIndexOf(v[0]));
  if (v === 'true' || v === 'false') return v === 'true';
  if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  if (v.startsWith('[')) {
    const items = [];
    for (const m of v.matchAll(/"([^"]*)"|'([^']*)'|\{([^}]*)\}/g)) {
      if (m[3] !== undefined) {
        const obj = {};
        for (const p of m[3].matchAll(/(\w+)\s*=\s*"([^"]*)"/g)) obj[p[1]] = p[2];
        items.push(obj);
      } else items.push(m[1] ?? m[2]);
    }
    return items;
  }
  if (v.startsWith('{')) {
    const obj = {};
    for (const p of v.matchAll(/(\w+)\s*=\s*"([^"]*)"/g)) obj[p[1]] = p[2];
    return obj;
  }
  return v;
}

// ---- files ----

function trackedFiles(dir) {
  try {
    const out = execFileSync('git', ['ls-files', '--', `tools/${dir}`], { cwd: REPO, encoding: 'utf8' });
    const files = out.split('\n').filter(Boolean).map((f) => f.slice(`tools/${dir}/`.length));
    if (files.length) return files.sort();
  } catch {}
  // no git: walk the directory, skipping build and cache output
  const files = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (['__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', 'dist', 'build'].includes(e.name) || e.name.endsWith('.egg-info')) continue;
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else files.push(relative(join(TOOLS, dir), p).split('\\').join('/'));
    }
  };
  walk(join(TOOLS, dir));
  return files.sort();
}

// ---- signed content: SHA3-256 of each file as committed ----

/**
 * The last commit that touched tools/<dir>, and every file's SHA3-256 and
 * size as stored in that commit (the bytes GitHub serves, LF line endings),
 * not the working copy, which a Windows checkout may hold with CRLF.
 */
function committedHashes(dir, files) {
  try {
    const ref = execFileSync('git', ['log', '-1', '--format=%H', '--', `tools/${dir}`], { cwd: REPO, encoding: 'utf8' }).trim();
    if (!ref) return null;
    const dirty = execFileSync('git', ['status', '--porcelain', '--', `tools/${dir}`], { cwd: REPO, encoding: 'utf8' }).trim();
    if (dirty) console.warn(`tools catalog: tools/${dir} has uncommitted changes; hashes are of commit ${ref.slice(0, 12)}`);
    const input = files.map((f) => `${ref}:tools/${dir}/${f}`).join('\n') + '\n';
    const out = execFileSync('git', ['cat-file', '--batch'], { cwd: REPO, input, maxBuffer: 256 * 1024 * 1024 });
    const hashes = [];
    let pos = 0;
    for (const path of files) {
      const nl = out.indexOf(0x0a, pos);
      const header = out.subarray(pos, nl).toString('utf8');
      const m = header.match(/^[0-9a-f]+ blob (\d+)$/);
      if (!m) throw new Error(`git cat-file: ${header}`);
      const size = Number(m[1]);
      const blob = out.subarray(nl + 1, nl + 1 + size);
      hashes.push({ path, sha3_256: createHash('sha3-256').update(blob).digest('hex'), size });
      pos = nl + 1 + size + 1; // blob, then a newline
    }
    return { ref, hashes };
  } catch (err) {
    console.warn(`tools catalog: no committed hashes for tools/${dir}: ${err.message}`);
    return null;
  }
}

// ---- Python source ----

/** First paragraph of a module/function/class docstring. */
function docstringAt(text, index) {
  const m = text.slice(index).match(/^\s*(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')/);
  if (!m) return '';
  const body = (m[1] ?? m[2]).replace(/^\n+/, '');
  const lines = body.split('\n');
  const indent = Math.min(...lines.slice(1).filter((l) => l.trim()).map((l) => l.match(/^\s*/)[0].length), Infinity);
  const clean = [lines[0].trim(), ...lines.slice(1).map((l) => (indent === Infinity ? l : l.slice(indent)))].join('\n').trim();
  return clean.split(/\n\s*\n/)[0].replace(/\s*\n\s*/g, ' ').trim();
}

/** `def name(...)` signature, possibly spread over several lines. */
function signatureAt(text, start) {
  let depth = 0, i = text.indexOf('(', start);
  const open = i;
  for (; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) break;
  }
  const params = text.slice(open + 1, i).replace(/\s+/g, ' ').replace(/,\s*$/, '').trim();
  const rest = text.slice(i + 1, text.indexOf(':', i + 1) + 1);
  const ret = rest.match(/->\s*(.+):$/)?.[1]?.trim();
  return { params, ret, bodyStart: i + 1 + rest.length };
}

function pythonApi(pkgDir, initText) {
  const all = initText.match(/__all__\s*=\s*\[([\s\S]*?)\]/)?.[1];
  if (!all) return [];
  const names = [...all.matchAll(/["'](\w+)["']/g)].map((m) => m[1]);
  // module that each name is imported from
  const fromModule = new Map();
  for (const m of initText.matchAll(/from\s+([\w.]+)\s+import\s+(\(([\s\S]*?)\)|[^\n]+)/g)) {
    for (const n of (m[3] ?? m[2]).split(/[,\s]+/).filter(Boolean)) fromModule.set(n.split(' as ')[0], m[1]);
  }
  const sources = new Map();
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory() && e.name !== '__pycache__') walk(p);
      else if (e.name.endsWith('.py')) sources.set(p, read(p));
    }
  };
  walk(pkgDir);

  const api = [];
  for (const name of names) {
    let entry = null;
    for (const [path, text] of sources) {
      const cls = new RegExp(`^class ${name}\\b(\\(([^)]*)\\))?:`, 'm').exec(text);
      const fn = new RegExp(`^(async )?def ${name}\\(`, 'm').exec(text);
      const constant = new RegExp(`^${name}\\s*(:[^=\\n]+)?=`, 'm').exec(text);
      const module = relative(join(pkgDir, '..'), path).replace(/\\/g, '/').replace(/\.py$/, '').replace(/\/__init__$/, '').replace(/\//g, '.');
      if (cls) {
        const bases = cls[2]?.trim() || '';
        const bodyStart = cls.index + cls[0].length;
        const next = text.slice(bodyStart).search(/^\S/m);
        const body = next === -1 ? text.slice(bodyStart) : text.slice(bodyStart, bodyStart + next);
        const methods = [];
        for (const m of body.matchAll(/^    (?:@(\w+)[^\n]*\n    )?(async )?def (\w+)\(/gm)) {
          const mname = m[3];
          if (mname.startsWith('_') && mname !== '__init__') continue;
          const sig = signatureAt(body, m.index + m[0].length - 1);
          const params = sig.params.replace(/^(self|cls)\s*,?\s*/, '');
          methods.push({
            name: mname,
            decorator: m[1] || undefined,
            is_async: !!m[2] || undefined,
            signature: `(${params})${sig.ret ? ` -> ${sig.ret}` : ''}`,
            doc: docstringAt(body, sig.bodyStart),
          });
        }
        const isError = /Error|Exception/.test(bases) || /Error$|Exception$/.test(name);
        const isEnum = /\bEnum\b/.test(bases);
        entry = { name, kind: isError ? 'exception' : isEnum ? 'enum' : 'class', module, bases: bases || undefined, doc: docstringAt(text, bodyStart), methods: isError ? [] : methods };
        break;
      }
      if (fn) {
        const sig = signatureAt(text, fn.index + fn[0].length - 1);
        entry = { name, kind: 'function', module, is_async: !!fn[1] || undefined, signature: `(${sig.params})${sig.ret ? ` -> ${sig.ret}` : ''}`, doc: docstringAt(text, sig.bodyStart) };
        break;
      }
      if (constant && path.endsWith('__init__.py') === false) {
        entry = { name, kind: 'constant', module, doc: '' };
        break;
      }
    }
    api.push(entry ?? { name, kind: 'export', module: fromModule.get(name) ?? '', doc: '' });
  }
  return api;
}

// ---- README ----

function slugify(text) {
  return text.toLowerCase().replace(/<[^>]+>/g, '').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-');
}

function renderReadme(markdown, dir) {
  // the page shows the title and badges itself
  const body = markdown
    .replace(/^# .*\n+/, '')
    .split('\n')
    .filter((l) => !/^\s*(!\[[^\]]*\]\(https:\/\/img\.shields\.io[^)]*\)\s*)+$/.test(l))
    .join('\n');
  const toc = [];
  const used = new Map();
  const marked = new Marked({ gfm: true });
  marked.use({
    renderer: {
      heading({ tokens, depth }) {
        const text = this.parser.parseInline(tokens);
        let id = slugify(text) || 'section';
        const n = used.get(id) ?? 0;
        used.set(id, n + 1);
        if (n) id = `${id}-${n}`;
        if (depth <= 3) toc.push({ depth, text: text.replace(/<[^>]+>/g, ''), id });
        return `<h${depth} id="${id}"><a href="#${id}" class="anchor">#</a>${text}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        let url = href;
        if (url && !/^(https?:|mailto:|#)/.test(url)) {
          const path = posix.normalize(posix.join(`tools/${dir}`, url.replace(/^\.\//, '')));
          url = `${GITHUB}/${path.startsWith('tools/') ? 'blob' : 'tree'}/${BRANCH}/${path}`;
        }
        const external = /^https?:/.test(url);
        return `<a href="${url}"${title ? ` title="${title}"` : ''}${external ? ' target="_blank" rel="noopener"' : ''}>${text}</a>`;
      },
      code({ text, lang }) {
        const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        const language = (lang || '').split(/\s/)[0];
        return `<div class="code-block"><div class="code-head"><span>${language || 'text'}</span><button type="button" class="copy-code">Copy</button></div><pre><code class="language-${language}">${esc}</code></pre></div>\n`;
      },
    },
  });
  const html = marked
    .parse(body)
    .replace(/<table>/g, '<div class="table-wrap"><table>')
    .replace(/<\/table>/g, '</table></div>');
  return { html, toc };
}

// ---- action.yml (flat subset: inputs / outputs) ----

function parseAction(text) {
  const result = { name: '', description: '', inputs: [], outputs: [] };
  result.name = text.match(/^name:\s*'?([^'\n]+)'?/m)?.[1] ?? '';
  result.description = text.match(/^description:\s*'?([^'\n]+)'?/m)?.[1] ?? '';
  for (const section of ['inputs', 'outputs']) {
    const block = text.match(new RegExp(`^${section}:\\n((?:  .*\\n|\\n)*)`, 'm'))?.[1] ?? '';
    for (const m of block.matchAll(/^  ([\w-]+):\n((?:    .*\n?)*)/gm)) {
      const field = (k) => m[2].match(new RegExp(`^    ${k}:\\s*'?(.*?)'?\\s*$`, 'm'))?.[1];
      const entry = { name: m[1], description: field('description') ?? '' };
      if (section === 'inputs') {
        entry.required = field('required') === 'true';
        entry.default = field('default') ?? '';
      }
      result[section].push(entry);
    }
  }
  return result;
}

// ---- main ----

const tools = [];
for (const dir of readdirSync(TOOLS).sort()) {
  const root = join(TOOLS, dir);
  if (!statSync(root).isDirectory() || !existsSync(join(root, 'pyproject.toml'))) continue;
  const py = parseToml(read(join(root, 'pyproject.toml')));
  const project = py.project ?? {};
  const files = trackedFiles(dir);

  const pkg = (py.tool?.hatch?.build?.targets?.wheel?.packages?.[0]) ?? `src/${project.name.replace(/-/g, '_')}`;
  const pkgDir = join(root, pkg);
  const initPath = join(pkgDir, '__init__.py');
  const api = existsSync(initPath) ? pythonApi(pkgDir, read(initPath)) : [];

  const sourceFiles = files.filter((f) => f.startsWith('src/') && f.endsWith('.py'));
  const testFiles = files.filter((f) => /^tests\/.*test_.*\.py$/.test(f));
  const sourceLines = sourceFiles.reduce((n, f) => n + read(join(root, f)).split('\n').filter((l) => l.trim()).length, 0);
  const testCount = testFiles.reduce((n, f) => n + (read(join(root, f)).match(/^\s*(async )?def test_\w+/gm)?.length ?? 0), 0);

  const examples = files
    .filter((f) => f.startsWith('examples/') && /\.(py|ya?ml|sh|toml|json)$/.test(f))
    .map((f) => {
      const code = read(join(root, f));
      const doc = f.endsWith('.py') ? docstringAt(code, 0) : '';
      const title = f.endsWith('.py')
        ? (code.match(/^\s*"""\s*\n?([^\n]+)/)?.[1]?.trim() ?? posix.basename(f))
        : posix.basename(f);
      const description = doc && doc !== title ? doc.replace(title, '').trim() : '';
      return { path: f, title, description, code };
    });

  const readme = existsSync(join(root, 'README.md')) ? renderReadme(read(join(root, 'README.md')), dir) : { html: '', toc: [] };
  const action = existsSync(join(root, 'action.yml')) ? parseAction(read(join(root, 'action.yml'))) : null;

  const extras = {};
  for (const [k, v] of Object.entries(project['optional-dependencies'] ?? {})) extras[k] = v;
  const committed = committedHashes(dir, files);

  tools.push({
    dir,
    package: project.name,
    version: project.version,
    description: project.description ?? '',
    license: typeof project.license === 'string' ? project.license : project.license?.text ?? '',
    requires_python: project['requires-python'] ?? '',
    keywords: project.keywords ?? [],
    classifiers: project.classifiers ?? [],
    dependencies: project.dependencies ?? [],
    extras,
    scripts: Object.entries(project.scripts ?? {}).map(([name, target]) => ({ name, target })),
    module: pkg.split('/').pop(),
    readme_html: readme.html,
    readme_toc: readme.toc,
    examples,
    api,
    action,
    files,
    // commit the hashes come from; links and in-browser checks use it
    ref: committed?.ref ?? null,
    file_hashes: committed?.hashes ?? [],
    stats: {
      source_files: sourceFiles.length,
      source_lines: sourceLines,
      test_files: testFiles.length,
      test_count: testCount,
      example_count: examples.length,
    },
    github_url: `${GITHUB}/tree/${BRANCH}/tools/${dir}`,
    pypi_url: `https://pypi.org/project/${project.name}/`,
  });
}

mkdirSync(dirname(OUT), { recursive: true });
const json = JSON.stringify({ github: GITHUB, branch: BRANCH, tools }, null, 1) + '\n';
const previous = existsSync(OUT) ? readFileSync(OUT, 'utf8') : '';
if (previous !== json) writeFileSync(OUT, json);
console.log(`tools catalog: ${tools.length} tools, ${tools.reduce((n, t) => n + t.stats.test_count, 0)} tests${previous === json ? ' (unchanged)' : ''}`);
