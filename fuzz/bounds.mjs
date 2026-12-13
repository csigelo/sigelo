// SPDX-License-Identifier: MIT
// Parse-time and verify-time resource bounds, ts against go (64-bit and 32-bit ARM): each input is
// verified by a fresh process per side, timed, its peak RSS read, and the answers compared.
//
//   node fuzz/bounds.mjs [--only name,name] [--scale 1] [--no32] [--timeout 300]
//
// Every input is built here, deterministically, in memory (nothing is checked in). --scale 0.1 for
// a quick run. A line per input: size, ts ms / MB, go64 ms / MB, go32 ms / MB, same|DIFF.
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TMP = process.env.TMPDIR || '/tmp';
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i < 0 ? d : process.argv[i + 1]; };

function brief(s) { if (!s.startsWith('{')) return s.slice(0, 120); const j = JSON.parse(s); return `accept att=${Object.values(j.attestations).flat().length} rej=${j.rejected.attestations}`; }

if (process.argv[2] === '--child') { // ts side, one input, in a fresh process
  const S = await import('../ts/dist/sigelo.js');
  const { canonicalize, parseBytes } = await import('../ts/dist/jcs.js');
  const bytes = readFileSync(process.argv[3]);
  const t0 = process.hrtime.bigint();
  let out;
  try { out = canonicalize(S.verify(parseBytes(bytes), Number(process.argv[4]))); } catch (e) { out = (e.name === 'SigeloError' || e.name === 'JcsError' ? 'REJECT: ' : `CRASH ${e.name}: `) + e.message; }
  const ms = Number((process.hrtime.bigint() - t0) / 1000000n);
  // the answer as its sha256 and a summary: a 10 MB answer written to a pipe right before exit was cut
  process.stdout.write(JSON.stringify({ ms, rssMB: Math.round(process.resourceUsage().maxRSS / 1024), sha: createHash('sha256').update(out).digest('hex'), brief: brief(out) }));
} else {

const S = await import('../ts/dist/sigelo.js');
const V = JSON.parse(readFileSync(path.join(ROOT, 'test-vectors.json'), 'utf8'));
const NOW = V.now;
const SCALE = Number(arg('scale', '1'));
const TIMEOUT = Number(arg('timeout', '300')) * 1000;
const n = (x) => Math.max(1, Math.round(x * SCALE));
const B = V.vectors.bundle.bundle;
const clone = (x) => JSON.parse(JSON.stringify(x));
const seed = (k) => Uint8Array.from(Buffer.from(V.seeds[k], 'hex'));
const WORLD = V.vectors.world_genesis.doc, WDID = V.vectors.world_genesis.expect_did;
const N0 = S.did(B.genesis);
const att = (claims, o = {}) => S.attest({ secret: seed('world'), iss: WDID, sub: N0, iat: NOW - 100, exp: NOW + 86400, ctx: 'bounds', admission: 'open', claims, ...o });
const withAtts = (atts) => ({ ...clone(B), attestations: atts, bindings: [], issuers: [WORLD] });
const text = (b) => Buffer.from(JSON.stringify(b), 'utf8');

// name → () => Buffer
const INPUTS = {
  'claims-string-10MB': () => text(withAtts([att({ s: 'x'.repeat(n(10e6)) })])),
  'claims-escaped-string-12MB': () => { const a = att({ s: 'A'.repeat(n(2e6)) }); return Buffer.from(JSON.stringify(withAtts([a])).replace(/A{1000}/g, '\\u0041'.repeat(1000))); },
  'attestations-100k-unknown-issuer': () => { const a = att({ k: 1 }); a.body.iss = 'did:sigelo:zUnknown'; return text(withAtts(Array.from({ length: n(1e5) }, () => a))); },
  'attestations-100k-junk': () => text(withAtts(Array.from({ length: n(1e5) }, (_, i) => (i % 3 ? {} : i % 2 ? null : [])))),
  'attestations-2k-valid': () => text(withAtts(Array.from({ length: n(2000) }, () => att({ k: 1 })))),
  'claims-100k-keys': () => text(withAtts([att(Object.fromEntries(Array.from({ length: n(1e5) }, (_, i) => ['k' + i, i])))])),
  'claims-50k-keys-200-char-common-prefix': () => text(withAtts([att(Object.fromEntries(Array.from({ length: n(5e4) }, (_, i) => ['P'.repeat(200) + i, 0])))])),
  'claims-50k-keys-astral-vs-bmp': () => text(withAtts([att(Object.fromEntries(Array.from({ length: n(5e4) }, (_, i) => [(i % 2 ? '\u{1D11E}' : '～').repeat(20) + String.fromCharCode(0x4e00 + (i % 20000)) + i, 0])))])),
  'claims-array-1M': () => text(withAtts([att({ a: new Array(n(1e6)).fill(0) })])),
  'claims-10k-siblings-depth-500': () => { let deep = 0; for (let i = 0; i < 500; i++) deep = [deep]; const s = JSON.stringify(deep); const a = att({ k: 1 }); const t = JSON.stringify(withAtts([a])); return Buffer.from(t.replace('"claims":{"k":1}', `"claims":{"k":[${new Array(n(1e4)).fill(s).join(',')}]}`)); },
  'number-1M-digits-in-claims': () => Buffer.from(JSON.stringify(withAtts([att({ k: 1 })])).replace('"claims":{"k":1}', `"claims":{"k":1${'0'.repeat(n(1e6))}}`)),
  'whitespace-10MB': () => Buffer.from(' '.repeat(n(5e6)) + JSON.stringify(withAtts([att({ k: 1 })])) + '\n'.repeat(n(5e6))),
  'issuers-20k-copies': () => text({ ...withAtts([att({ k: 1 })]), issuers: new Array(n(2e4)).fill(WORLD) }),
  'rotations-2k-same-node-bad-sig-next': () => { const r = clone(B.rotations[0]); r.sig_next = r.sig; return text({ ...clone(B), rotations: [...B.rotations, ...new Array(n(2000)).fill(r)], attestations: [], bindings: [] }); },
  'dup-key-at-end-of-100k-keys': () => Buffer.from(JSON.stringify(withAtts([att({ k: 1 })])).replace('"claims":{"k":1}', `"claims":{${Array.from({ length: n(1e5) }, (_, i) => `"k${i}":0`).join(',')},"k0":1}`)),
};

const only = arg('only', '');
const sel = only ? only.split(',') : Object.keys(INPUTS);
const dir = path.join(TMP, 'sigelo-bounds'); mkdirSync(dir, { recursive: true });
const env = { ...process.env, GOFLAGS: '-mod=mod', GOPROXY: 'off', CGO_ENABLED: '0' };
const bins = { go64: path.join(dir, 'driver64') };
if (!process.argv.includes('--no32')) bins.go32 = path.join(dir, 'driver32');
for (const [k, bin] of Object.entries(bins)) {
  const r = spawnSync('go', ['build', '-o', bin, '.'], { cwd: path.join(ROOT, 'fuzz/go-driver'), env: k === 'go32' ? { ...env, GOARCH: 'arm', GOARM: '7' } : env, stdio: 'inherit' });
  if (r.status !== 0) throw new Error('go build ' + k);
}
const goRun = (bin, bytes) => {
  const req = JSON.stringify({ op: 'verify', b64: bytes.toString('base64'), now: NOW }) + '\n' + JSON.stringify({ op: 'rusage' }) + '\n';
  const t0 = Date.now();
  const r = spawnSync(bin, [], { input: req, maxBuffer: 1 << 30, timeout: TIMEOUT });
  const wall = Date.now() - t0;
  if (r.status !== 0 || !r.stdout.length) return { sha: '-', brief: `FAILED status=${r.status} signal=${r.signal} ${String(r.stderr).slice(0, 300)}`, ms: wall, rssMB: NaN };
  const [a, b] = r.stdout.toString().trim().split('\n').map((l) => Buffer.from(JSON.parse(l).b, 'base64').toString());
  const m = /maxrss_kb=(\d+) last_ms=(\d+)/.exec(b);
  return { sha: createHash('sha256').update(a).digest('hex'), brief: brief(a), ms: Number(m[2]), rssMB: Math.round(Number(m[1]) / 1024) };
};
const tsRun = (file) => {
  const r = spawnSync(process.execPath, ['--max-old-space-size=4096', fileURLToPath(import.meta.url), '--child', file, String(NOW)], { maxBuffer: 1 << 30, timeout: TIMEOUT });
  if (r.status !== 0) return { sha: '-', brief: `FAILED status=${r.status} signal=${r.signal} ${String(r.stderr).slice(0, 300)}`, ms: NaN, rssMB: NaN };
  return JSON.parse(r.stdout.toString());
};
const rows = [];
for (const name of sel) {
  const bytes = INPUTS[name]();
  const file = path.join(dir, name + '.json');
  writeFileSync(file, bytes);
  const t = tsRun(file);
  const g = Object.fromEntries(Object.entries(bins).map(([k, b]) => [k, goRun(b, bytes)]));
  const same = Object.values(g).every((x) => x.sha === t.sha);
  const row = { name, MB: +(bytes.length / 1e6).toFixed(2), ts: [t.ms, t.rssMB], ...Object.fromEntries(Object.entries(g).map(([k, x]) => [k, [x.ms, x.rssMB]])), same, result: t.brief };
  if (!same) row.go = Object.fromEntries(Object.entries(g).map(([k, x]) => [k, x.brief]));
  rows.push(row);
  console.log(`${name.padEnd(42)} ${String(row.MB).padStart(6)} MB  ts ${t.ms}ms/${t.rssMB}MB  ${Object.entries(g).map(([k, x]) => `${k} ${x.ms}ms/${x.rssMB}MB`).join('  ')}  ${same ? 'same' : 'DIFF'}  ${row.result}${same ? '' : '  go: ' + JSON.stringify(row.go)}`);
}
writeFileSync(path.join(dir, `bounds-${SCALE}.json`), JSON.stringify(rows, null, 1));
}
