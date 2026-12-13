#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// release/licence.mjs — which licence each path carries, and the SPDX headers that say it.
//
//   node release/licence.mjs [root]           check: exit 1 if a file under an AGPL path says MIT in
//                                             its header, or one under an MIT path says AGPL
//   node release/licence.mjs --write [root]   rewrite MIT headers under the AGPL paths (idempotent)
//
// The protocol (csigelo/sigelo) is MIT. The apps, the relay and the sites (the apps repository,
// release/publish.sh --apps) are AGPL-3.0-only. A header is an SPDX line in a file's first 5
// lines; a file with no header is not checked. Third-party files keep their own licence (THIRD_PARTY).
// package.json `license` fields follow the same rule (checked, and written by --write).
// Also a module: licenceOf(path), check(root), write(root).
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const AGPL = 'AGPL-3.0-only', MIT = 'MIT';
/** The AGPL paths: everything else is MIT. */
export const AGPL_PATHS = ['apps/', 'relay/', 'site/', 'tools/sim/', 'tools/gate/', 'tools/demo/', '.claude-plugin/', 'release/apps-root/',
  // the root's package (the protocol for the apps-side files with no package of their own) and its suites
  'package.json', 'package-lock.json', 'test.mjs',
  // the apps repository's own workflows
  '.github/workflows/apps.yml', '.github/workflows/release-apps.yml', '.github/workflows/desktop.yml'];
/** Vendored third-party files: their upstream licence stays (each file names its source). */
export const THIRD_PARTY = ['apps/contact/bip39-english.mjs', ...['french', 'italian', 'portuguese', 'spanish'].map((l) => `apps/contact/bip39-${l}.mjs`)];
/** Copies that are not ours to label: generated or vendored output, never a source. */
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'dist-dark', 'build', '.gradle', 'vendor']);
const SKIP_PATHS = ['apps/android/app/src/main/assets/'];

export const licenceOf = (rel) => (AGPL_PATHS.some((p) => rel.startsWith(p)) ? AGPL : MIT);
const HEADER = /SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)/;

function* files(root, dir = root) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name), rel = relative(root, p).split(sep).join('/');
    // A nested repository or worktree (its own .git) is not this tree: wt/<branch> checkouts live here.
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !SKIP_PATHS.some((s) => (rel + '/').startsWith(s)) && !existsSync(join(p, '.git'))) yield* files(root, p); continue; }
    if (e.isFile()) yield rel;
  }
}
/** The header line's index among the first 5 lines and its licence, or null. */
function header(text) {
  const lines = text.split('\n', 6).slice(0, 5);
  for (let i = 0; i < lines.length; i++) { const m = HEADER.exec(lines[i]); if (m) return { i, id: m[1] }; }
  return null;
}
const isText = (buf) => !buf.subarray(0, 8000).includes(0);

/** → [problem lines]: headers and package.json licences against licenceOf. */
export function check(root) {
  const bad = [];
  for (const rel of files(root)) {
    if (THIRD_PARTY.includes(rel)) continue;
    const want = licenceOf(rel), buf = readFileSync(join(root, rel));
    if (!isText(buf)) continue;
    const text = buf.toString('utf8'), h = header(text);
    if (h && (h.id === MIT || h.id === AGPL) && h.id !== want) bad.push(`${rel}:${h.i + 1}: SPDX ${h.id}, the path is ${want}`);
    if (rel.endsWith('package.json') && !rel.includes('/test/') && !rel.includes('fixture')) {
      let pkg; try { pkg = JSON.parse(text); } catch { continue; }
      if (typeof pkg.license === 'string' && (pkg.license === MIT || pkg.license === AGPL) && pkg.license !== want) bad.push(`${rel}: "license": "${pkg.license}", the path is ${want}`);
    }
    // A lockfile's own entries (the package and its local links, not node_modules) say the same.
    if (rel.endsWith('package-lock.json')) {
      let lock; try { lock = JSON.parse(text); } catch { continue; }
      for (const [k, e] of Object.entries(lock.packages ?? {})) {
        if (/(^|\/)node_modules\//.test(k) || typeof e?.license !== 'string' || e.link) continue;
        const at = join(rel, '..', k || '.').split(sep).join('/'), w = k === '' ? licenceOf(rel) : licenceOf(at.endsWith('/') ? at : at + '/');
        if ((e.license === MIT || e.license === AGPL) && e.license !== w && !at.startsWith('..')) bad.push(`${rel}: packages["${k}"].license ${e.license}, ${at} is ${w}`);
      }
    }
  }
  return bad;
}

/** Rewrites every MIT header and package.json licence under an AGPL path; → the files changed. */
export function write(root) {
  const changed = [];
  for (const rel of files(root)) {
    if (THIRD_PARTY.includes(rel) || licenceOf(rel) !== AGPL) continue;
    const buf = readFileSync(join(root, rel));
    if (!isText(buf)) continue;
    let text = buf.toString('utf8');
    const h = header(text);
    if (h && h.id === MIT) {
      const lines = text.split('\n');
      lines[h.i] = lines[h.i].replace(HEADER, `SPDX-License-Identifier: ${AGPL}`);
      text = lines.join('\n');
    }
    if (rel.endsWith('package.json')) text = text.replace(/("license":\s*)"MIT"/, `$1"${AGPL}"`);
    if (rel.endsWith('package-lock.json')) {
      const lock = JSON.parse(text);
      for (const [k, e] of Object.entries(lock.packages ?? {})) {
        if (/(^|\/)node_modules\//.test(k) || e?.license !== MIT) continue;
        const at = join(rel, '..', k || '.').split(sep).join('/');
        if ((k === '' ? licenceOf(rel) : licenceOf(at + '/')) === AGPL) e.license = AGPL;
      }
      const out = JSON.stringify(lock, null, 2) + '\n';
      if (out !== text && JSON.stringify(JSON.parse(out)) !== JSON.stringify(JSON.parse(text))) text = out;
    }
    if (text !== buf.toString('utf8')) { writeFileSync(join(root, rel), text); changed.push(rel); }
  }
  return changed;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2), w = args.includes('--write');
  const root = resolve(args.find((a) => !a.startsWith('--')) ?? join(fileURLToPath(import.meta.url), '..', '..'));
  if (!existsSync(root) || !statSync(root).isDirectory()) { console.error(`licence.mjs: ${root} is not a directory`); process.exit(2); }
  if (w) { const c = write(root); console.log(`licence.mjs: ${c.length} files rewritten to ${AGPL}`); }
  const bad = check(root);
  for (const b of bad) console.log(`FAIL ${b}`);
  if (bad.length) process.exit(1);
  console.log('ALL PASS licence headers');
}
