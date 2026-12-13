// SPDX-License-Identifier: MIT
// Differential fuzzer: ts/ (in process) against go/ (fuzz/go-driver, a 64-bit and a 32-bit ARM
// build) on the same bytes. Compares the §9.1 result or the rejection reason exactly, and JCS /
// signing-input bytes. Deterministic: every case is a function of (--seed, its index).
//
//   node fuzz/fuzz.mjs [--seed N] [--cases N] [--from K] [--kinds mut,resign,gen,jcs]
//                      [--no32] [--out DIR] [--case K] [--dump]
//
// See fuzz/README.md. Needs `npx tsc` in ts/ and the Go toolchain (it builds the driver).
import { readFileSync, mkdirSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as S from '../ts/dist/sigelo.js';
import { canonicalize, canonicalizeBody, parseBytes } from '../ts/dist/jcs.js';
import { createRequire } from 'node:module';
// The ts package's own dependencies, resolved from ts/ (cd ts && npm ci first): the export ships no installed packages.
const tsRequire = createRequire(new URL('../ts/package.json', import.meta.url));
const ed = tsRequire('@noble/ed25519');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i < 0 ? d : process.argv[i + 1]; };
const flag = (k) => process.argv.includes('--' + k);
const SEED = Number(arg('seed', '20261213'));
const CASES = Number(arg('cases', '1000'));
const FROM = Number(arg('from', '0'));
const KINDS = arg('kinds', 'mut,resign,gen,jcs').split(',');
const ONE = arg('case', undefined);
const TMP = process.env.TMPDIR || '/tmp';
const OUT = arg('out', path.join(TMP, `sigelo-fuzz-${SEED}`));

// ------------------------------------------------------------------ PRNG (splitmix32 per case)
function rng(seed) {
  let s = seed >>> 0;
  const next = () => { s = (s + 0x9e3779b9) >>> 0; let z = s; z = Math.imul(z ^ (z >>> 16), 0x85ebca6b); z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35); return ((z ^ (z >>> 16)) >>> 0) / 4294967296; };
  const R = {
    f: next,
    int: (n) => Math.floor(next() * n),
    range: (a, b) => a + Math.floor(next() * (b - a + 1)),
    pick: (a) => a[Math.floor(next() * a.length)],
    chance: (p) => next() < p,
    bytes: (n) => Uint8Array.from({ length: n }, () => Math.floor(next() * 256)),
    shuffle: (a) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(next() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; },
  };
  return R;
}
const caseSeed = (i) => (Math.imul(SEED ^ 0x5bd1e995, 0x01000193) + Math.imul(i + 1, 0x9e3779b1)) >>> 0;

// ------------------------------------------------------------------ corpus from test-vectors.json
const VT = readFileSync(path.join(ROOT, 'test-vectors.json'), 'utf8');
const V = JSON.parse(VT);
const NOW = V.now;
const clone = (x) => JSON.parse(JSON.stringify(x));
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const SECRETS = new Map(); // multibase public key → 32-byte seed
const pubOf = (sec) => S.encodeKey(ed.getPublicKey(sec));
for (const h of Object.values(V.seeds)) SECRETS.set(pubOf(hex(h)), hex(h));

const BASE = V.vectors.bundle.bundle;
const corpus = []; // { text, now }
const addB = (b, now = NOW) => corpus.push({ text: JSON.stringify(b), now });
for (const v of Object.values(V.vectors)) if (v && v.bundle) addB(v.bundle, v.now ?? NOW);
for (const c of Object.values(V.negative.parity.cases)) {
  if (c.raw !== undefined) corpus.push({ text: c.raw, now: V.negative.parity.now });
  else if (c.bundle !== undefined) addB(c.bundle, V.negative.parity.now);
}
// every signed vector object, placed into the base bundle in its own slot (and, by mutation, others)
for (const [, v] of [...Object.entries(V.vectors), ...Object.entries(V.negative)]) {
  if (!v || typeof v !== 'object' || !v.body || typeof v.body !== 'object') continue;
  const b = clone(BASE);
  const t = v.body.typ;
  if (t === 'attestation' && v.sig) b.attestations.push({ body: v.body, sig: v.sig });
  else if (t === 'binding' && v.sig_id) b.bindings.push({ body: v.body, sig_id: v.sig_id, ...(v.sig_addr !== undefined && { sig_addr: v.sig_addr }) });
  else if (t === 'rotation' && v.next_genesis) b.rotations.push({ body: v.body, sig: v.sig, sig_next: v.sig_next, next_genesis: v.next_genesis });
  else if (v.sig) b.attestations.push({ body: v.body, sig: v.sig }); // challenge / invoice: wrong slot
  else continue;
  addB(b);
}
for (const k of ['genesis', 'member_genesis', 'world_genesis']) { const b = clone(BASE); b.issuers.push(V.vectors[k].doc); addB(b); }

// genesis documents by DID, for re-signing: DID → genesis
const GEN = new Map();
const noteGenesis = (g) => { try { GEN.set(S.did(g), g); } catch { /* malformed */ } };
const walk = (x) => { if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === 'object') { if (x.typ === 'genesis') noteGenesis(x); Object.values(x).forEach(walk); } };
walk(V);

// ------------------------------------------------------------------ tree: JSON text that can hold anything
// node: {t:'o', m:[[keyToken, node]]} | {t:'a', v:[node]} | {t:'x', s:token}   (token = raw text)
function tparse(text) {
  let i = 0;
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  const strTok = () => { const st = i++; while (text[i] !== '"') { if (text[i] === '\\') i++; i++; if (i > text.length) throw new Error('tparse'); } i++; return text.slice(st, i); };
  function val() {
    ws();
    const c = text[i];
    if (c === '{') { i++; const m = []; ws(); if (text[i] === '}') { i++; return { t: 'o', m }; }
      for (;;) { ws(); const k = strTok(); ws(); i++; const v = val(); m.push([k, v]); ws(); if (text[i++] === '}') return { t: 'o', m }; } }
    if (c === '[') { i++; const v = []; ws(); if (text[i] === ']') { i++; return { t: 'a', v }; }
      for (;;) { v.push(val()); ws(); if (text[i++] === ']') return { t: 'a', v }; } }
    if (c === '"') return { t: 'x', s: strTok() };
    const m = /^(-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?|true|false|null)/.exec(text.slice(i, i + 500));
    if (!m) throw new Error('tparse at ' + i);
    i += m[0].length; return { t: 'x', s: m[0] };
  }
  return val();
}
function tser(n, w = () => '') {
  const out = [];
  const go = (n) => {
    if (n.t === 'x') return void out.push(n.s);
    if (n.t === 'a') { out.push('[', w()); n.v.forEach((c, j) => { if (j) out.push(w(), ',', w()); go(c); }); out.push(w(), ']'); return; }
    out.push('{', w()); n.m.forEach(([k, v], j) => { if (j) out.push(w(), ',', w()); out.push(k, w(), ':', w()); go(v); }); out.push(w(), '}');
  };
  go(n);
  return out.join('');
}
const toTree = (v) => tparse(jstr(v));
// JSON.stringify, but -0 stays -0 and lone surrogates are escaped (V8 already does the latter)
const jstr = (v) => JSON.stringify(v, (k, x) => (Object.is(x, -0) ? '__NEG0__' : x)).replace(/"__NEG0__"/g, '-0');
function nodes(n, out = [], parent = null, key = null, depth = 1) {
  out.push({ n, parent, key, depth });
  if (n.t === 'o') n.m.forEach((e, j) => nodes(e[1], out, n, j, depth + 1));
  if (n.t === 'a') n.v.forEach((c, j) => nodes(c, out, n, j, depth + 1));
  return out;
}
const setChild = (p, k, c) => { if (p.t === 'o') p.m[k][1] = c; else p.v[k] = c; };
const getKey = (o, name) => o.t === 'o' ? o.m.find(([k]) => k === JSON.stringify(name))?.[1] : undefined;

// ------------------------------------------------------------------ value pools
const P53 = 9007199254740991;
const NUMS = ['0', '-0', '1', '-1', '00', '01', '-01', '1.0', '1e2', '1E2', '1e+2', '1e-2', '-0.0', '0e0', '0.0', '1E400',
  '9007199254740991', '9007199254740992', '9007199254740993', '-9007199254740991', '-9007199254740992',
  '9223372036854775807', '9223372036854775808', '-9223372036854775808', '-9223372036854775809', '18446744073709551616',
  '2147483647', '2147483648', '4294967295', '4294967296', '-2147483649', '1' + '0'.repeat(400), '-' + '9'.repeat(30),
  String(NOW), String(NOW - 1), String(NOW + 1), '.5', '+1', '1.', '-', '0x10', 'Infinity', 'NaN', '1e', '-e1'];
const STRS = ['', 'a', 'sigelo/0', 'sigelo/1', 'genesis', 'rotation', 'attestation', 'binding', 'bundle', 'challenge', 'invoice',
  'voluntary', 'recovery', 'open', 'invite', 'Open', 'ed25519-test', 'opaque-test', 'monero', 'z', 'z1', 'zz', 'z0',
  'did:sigelo:', 'sha256:', 'sha256:' + '0'.repeat(64), 'sha256:' + 'A'.repeat(64), '2026-09-07T00:00:00Z', '2024-02-29T23:59:59Z',
  '2023-02-29T00:00:00Z', '2026-09-07T00:00:60Z', '0000-01-01T00:00:00Z', '9999-12-31T23:59:59Z', '2026-09-07t00:00:00z',
  '\u0000', '\ud800', '\udfff', '\udc00\ud800', '𝄞', '﷐', '￿', '￾', '🿿', '﻿', '  ',
  '\u007f\u0080\u009f', 'é', 'é', '～', '𝄞', '__proto__', 'constructor', 'toString', 'hasOwnProperty', '0', '1', '-1', '4294967295'];
const KEYS = ['v', 'typ', 'key', 'recovery', 'created', 'nonce', 'iss', 'sub', 'iat', 'exp', 'ctx', 'admission', 'claims', 'admission_by',
  'admission_cost', 'id', 'method', 'addr', 'next', 'reason', 'recovery_key', 'body', 'sig', 'sig_next', 'sig_id', 'sig_addr',
  'next_genesis', 'genesis', 'rotations', 'bindings', 'attestations', 'issuers', 'did', 'amount', 'memo', 'x', '', '0', '1', '10', '2',
  '__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty', 'IAT', 'iat ', ' iat', 'ïat', '\u0000', '\ud800', '𝄞', '～'];
const NUM_NOW = () => [NOW, 0, 1, -1, NOW - 1, NOW + 1, 2147483647, 2147483648, 4294967295, 4294967296, P53, 1759276800, 1764979200];

// a JS string → a JSON string token, some code units escaped (lone surrogates always)
function strToken(R, s, pEsc = 0.3) {
  let o = '"';
  for (let j = 0; j < s.length; j++) {
    const c = s.charCodeAt(j);
    const hi = c >= 0xd800 && c <= 0xdbff && j + 1 < s.length && (s.charCodeAt(j + 1) & 0xfc00) === 0xdc00;
    const lone = c >= 0xd800 && c <= 0xdfff && !hi && !(c >= 0xdc00 && j > 0 && (s.charCodeAt(j - 1) & 0xfc00) === 0xd800);
    if (lone || c < 0x20 || R.chance(pEsc)) {
      const shortE = { 0x22: '\\"', 0x5c: '\\\\', 0x2f: '\\/', 8: '\\b', 9: '\\t', 10: '\\n', 12: '\\f', 13: '\\r' }[c];
      if (shortE && R.chance(0.5)) o += shortE;
      else { const h = c.toString(16).padStart(4, '0'); o += '\\u' + (R.chance(0.5) ? h.toUpperCase() : h); }
    } else if (c === 0x22 || c === 0x5c) o += '\\' + s[j];
    else if (hi) { o += s[j] + s[j + 1]; j++; }
    else o += s[j];
  }
  return o + '"';
}
function randStr(R) {
  switch (R.int(6)) {
    case 0: return R.pick(STRS);
    case 1: return R.pick(STRS) + R.pick(STRS);
    case 2: { let s = ''; const n = R.int(12); for (let j = 0; j < n; j++) s += String.fromCharCode(R.pick([R.int(0x80), R.int(0x10000), 0xd800 + R.int(0x800), R.int(0x20)])); return s; }
    case 3: return 'x'.repeat(R.pick([100, 1000, 65536, 200000]));
    case 4: return String.fromCodePoint(R.pick([0x1d11e, 0xff5e, 0x7e, 0x10ffff, 0x1fffe, 0xfdef, 0xfdcf, 0xfff0, 0xe000, 0x10000]));
    default: return R.pick(['did:sigelo:z', 'z']) + 'A'.repeat(R.pick([1, 43, 44, 63, 64, 88, 99, 100, 101]));
  }
}
function randVal(R, depth = 0) {
  const k = R.int(depth > 3 ? 4 : 7);
  if (k === 0) return { t: 'x', s: R.pick(NUMS) };
  if (k === 1) return { t: 'x', s: strToken(R, randStr(R)) };
  if (k === 2) return { t: 'x', s: R.pick(['true', 'false', 'null']) };
  if (k === 3) return { t: 'x', s: String(R.pick(NUM_NOW())) };
  if (k === 4) return { t: 'a', v: Array.from({ length: R.int(4) }, () => randVal(R, depth + 1)) };
  if (k === 5) return { t: 'o', m: Array.from({ length: R.int(4) }, () => [strToken(R, R.pick(KEYS), 0.1), randVal(R, depth + 1)]) };
  return nest(R.range(1, 6), randVal(R, depth + 1));
}
const nest = (n, inner, obj = false) => { let v = inner; for (let j = 0; j < n; j++) v = obj ? { t: 'o', m: [['"a"', v]] } : { t: 'a', v: [v] }; return v; };

// ------------------------------------------------------------------ mutations
const WS_OK = [' ', '\t', '\n', '\r', '\r\n', '  '];
const WS_BAD = ['\v', '\f', ' ', ' ', '﻿', '\u0000', '　', '\u0085'];
function treeMutate(R, root) {
  const all = nodes(root);
  const pick = () => R.pick(all);
  const objs = all.filter((e) => e.n.t === 'o');
  const arrs = all.filter((e) => e.n.t === 'a');
  const op = R.int(17);
  switch (op) {
    case 0: case 1: { const e = pick(); if (e.parent) setChild(e.parent, e.key, randVal(R)); return 'replace'; }
    case 2: { const o = R.pick(objs)?.n; if (o?.m.length) { const e = R.pick(o.m); e[0] = R.chance(0.5) ? strToken(R, R.pick(KEYS), 0.1) : strToken(R, JSON.parse(e[0]), 0.8); } return 'rename'; }
    case 3: { const o = R.pick(objs)?.n; if (o?.m.length) { const e = R.pick(o.m); const dup = [R.chance(0.5) ? e[0] : strToken(R, JSON.parse(e[0]), 0.9), R.chance(0.5) ? e[1] : randVal(R)]; o.m.splice(R.int(o.m.length + 1), 0, dup); } return 'dupkey'; }
    case 4: { const o = R.pick(objs)?.n; if (o?.m.length) o.m.splice(R.int(o.m.length), 1); return 'delkey'; }
    case 5: { const o = R.pick(objs)?.n; if (o) o.m.splice(R.int(o.m.length + 1), 0, [strToken(R, R.pick(KEYS), 0.1), randVal(R)]); return 'addkey'; }
    case 6: { const o = R.pick(objs)?.n; if (o) R.shuffle(o.m); return 'reorder'; }
    case 7: { // deep nesting: make the document depth land on 505..514
      const e = pick(); if (!e.parent) return 'nest-skip';
      const target = R.range(505, 514); const n = Math.max(1, target - e.depth);
      setChild(e.parent, e.key, nest(n, R.chance(0.5) ? e.n : { t: 'x', s: '0' }, R.chance(0.3))); return 'nest' + target;
    }
    case 8: { // re-escape a string token (value-preserving) or inject a hostile code point
      const strs = all.filter((e) => e.n.t === 'x' && e.n.s[0] === '"'); if (!strs.length) return 'esc-skip';
      const e = R.pick(strs); const s = JSON.parse(e.n.s);
      if (R.chance(0.5)) e.n.s = strToken(R, s, R.f());
      else { const at = R.int(s.length + 1); e.n.s = strToken(R, s.slice(0, at) + R.pick(STRS.slice(-22)) + s.slice(at), 0.2); }
      return 'escape';
    }
    case 9: { const nums = all.filter((e) => e.n.t === 'x' && /^-?[0-9]/.test(e.n.s)); if (nums.length) R.pick(nums).n.s = R.pick(NUMS); return 'number'; }
    case 10: { const a = R.pick(arrs)?.n; if (a?.v.length) a.v.splice(R.int(a.v.length + 1), 0, R.chance(0.7) ? JSON.parse(JSON.stringify(R.pick(a.v))) : randVal(R)); return 'arrdup'; }
    case 11: { const a = R.pick(arrs)?.n; if (a?.v.length) a.v.splice(R.int(a.v.length), 1); return 'arrdel'; }
    case 12: { const a = R.pick(arrs)?.n; if (a) R.shuffle(a.v); return 'arrshuffle'; }
    case 13: { // move an item between the bundle's slots: every typ in the wrong slot
      const slots = ['rotations', 'bindings', 'attestations', 'issuers'].map((k) => getKey(root, k)).filter((x) => x?.t === 'a');
      const src = R.pick(slots), dst = R.pick(slots); if (!src?.v.length) return 'move-skip';
      const it = src.v[R.int(src.v.length)]; dst.v.push(R.chance(0.5) ? it : JSON.parse(JSON.stringify(it))); return 'move';
    }
    case 14: { const e = pick(); if (e.parent) setChild(e.parent, e.key, R.chance(0.5) ? { t: 'a', v: [e.n] } : { t: 'o', m: [[strToken(R, R.pick(KEYS), 0), e.n]] }); return 'wrap'; }
    case 15: { const strs = all.filter((e) => e.n.t === 'x' && e.n.s[0] === '"'); if (strs.length) R.pick(strs).n.s = strToken(R, randStr(R), 0.1); return 'string'; }
    default: { const cl = getKey(root, 'attestations'); const e = pick(); if (e.parent) setChild(e.parent, e.key, nest(R.range(1, 8), randVal(R))); return cl ? 'nested-arr' : 'nested'; }
  }
}
function textMutate(R, buf) {
  const op = R.int(9);
  const b = Buffer.from(buf);
  const at = R.int(b.length + 1);
  switch (op) {
    case 0: if (b.length) b[Math.min(at, b.length - 1)] ^= 1 << R.int(8); return [b, 'bitflip'];
    case 1: if (b.length) b[Math.min(at, b.length - 1)] = R.int(256); return [b, 'byte'];
    case 2: return [Buffer.concat([b.subarray(0, at), b.subarray(Math.min(b.length, at + R.range(1, 8)))]), 'delete'];
    case 3: return [b.subarray(0, at), 'truncate'];
    case 4: return [Buffer.concat([Buffer.from('﻿'), b]), 'bom'];
    case 5: return [Buffer.concat([b, Buffer.from(R.pick([',', '}', ']', ' x', '\u0000', '\n\n', '{}', '﻿', ' ', '\t\r\n', '//', '0']))]), 'trailing'];
    case 6: return [Buffer.concat([b.subarray(0, at), Buffer.from(R.pick([...WS_OK, ...WS_BAD, '"', '\\', ',', ':', '{', '[', 'é', '😀'])), b.subarray(at)]), 'insert'];
    case 7: return [Buffer.concat([b.subarray(0, at), Buffer.from([R.pick([0x80, 0xc0, 0xc3, 0xe0, 0xed, 0xef, 0xf0, 0xf4, 0xf5, 0xff])]), b.subarray(at)]), 'badutf8'];
    default: { const st = R.int(b.length); return [Buffer.concat([b.subarray(0, at), b.subarray(st, Math.min(b.length, st + R.range(1, 40))), b.subarray(at)]), 'splice']; }
  }
}
const wsGen = (R) => { const mode = R.int(4); return mode === 0 ? () => '' : mode === 1 ? () => (R.chance(0.3) ? R.pick(WS_OK) : '') : mode === 2 ? () => R.pick(WS_OK) : () => (R.chance(0.2) ? R.pick(WS_OK) : ''); }; // bad whitespace: textMutate 'insert'

// ------------------------------------------------------------------ re-signing (JS level)
function signerFor(b, slot, item) {
  const body = item?.body;
  if (!body || typeof body !== 'object') return null;
  const gOf = (d) => GEN.get(d) ?? (d === safeDid(b.genesis) ? b.genesis : b.rotations?.find?.((r) => safeDid(r?.next_genesis) === d)?.next_genesis);
  if (slot === 'attestations') return SECRETS.get(gOf(body.iss)?.key ?? b.issuers?.find?.((g) => safeDid(g) === body.iss)?.key);
  if (slot === 'bindings') return SECRETS.get(gOf(body.id)?.key);
  if (slot === 'rotations') return SECRETS.get(body.reason === 'recovery' ? body.recovery_key : gOf(body.id)?.key);
  return null;
}
const safeDid = (g) => { try { return S.did(g); } catch { return undefined; } };
const trySign = (sec, body) => { try { return S.sign(sec, body); } catch { return undefined; } };
function jsMutateBody(R, body) {
  const ks = Object.keys(body);
  const op = R.int(8);
  const val = () => R.pick([
    () => R.pick([0, -0, 1, -1, P53, P53 + 1, -P53, 2147483648, 4294967296, NOW, NOW + 1, 1.5, 1e21]),
    () => randStr(R), () => null, () => true, () => [], () => ({}),
    () => { let v = 0; for (let j = 0, n = R.range(1, 507); j < n; j++) v = [v]; return v; },
    () => ({ [randStr(R)]: randStr(R), [R.pick(KEYS)]: [[R.int(9)]], '𝄞': 1, '～': 2, 'é': 3, 'é': 4 }),
  ])();
  if (op === 0) delete body[R.pick(ks)];
  else if (op === 1) body[R.pick(KEYS)] = val();
  else if (op <= 4) body[R.pick(ks)] = val();
  else if (op === 5 && 'claims' in body) body.claims = { [randStr(R)]: val(), nested: val() };
  else if (op === 6 && 'iat' in body) { body.iat = R.pick(NUM_NOW()); if ('exp' in body) body.exp = R.pick([body.iat, body.iat + 1, NOW, NOW + 1, P53, body.iat - 1]); }
  else if (op === 7) body.typ = R.pick(['attestation', 'binding', 'rotation', 'genesis', 'challenge', 'invoice', 'bundle']);
}

// ------------------------------------------------------------------ generator: valid-ish bundles from scratch
const ADM = ['open', 'captcha', 'invite', 'payment', 'human', 'stake'];
function genBundle(R) {
  const seed = () => R.bytes(32);
  const nonce = () => 'z' + bs58(R.bytes(R.pick([16, 16, 16, 1, 46])));
  const created = () => R.chance(0.98) ? '2026-09-07T00:00:00Z' : R.pick(['2024-02-29T23:59:59Z', '2023-02-29T00:00:00Z', '0000-02-29T00:00:00Z', '1900-02-29T00:00:00Z', '2026-04-31T00:00:00Z', '2026-12-31T23:59:60Z']);
  const recSeeds = [seed(), seed(), seed()];
  const commit = (sec) => 'sha256:' + Buffer.from(sha256raw(ed.getPublicKey(sec))).toString('hex');
  const mkNode = (rec) => { const sec = seed(); const g = { v: 'sigelo/0', typ: 'genesis', key: pubOf(sec), recovery: rec === null ? null : commit(rec), created: created(), nonce: nonce() }; SECRETS.set(g.key, sec); return { sec, g, did: S.did(g), rec }; };
  for (const r of recSeeds) SECRETS.set(pubOf(r), r);
  const n0 = mkNode(R.chance(0.15) ? null : recSeeds[0]);
  const nodesL = [n0];
  const rotations = [];
  const iatPool = [0, 1, NOW - 100, NOW, NOW + 100, 2147483647, 2147483648, 4294967295, 4294967296, P53, 1759276800];
  const steps = R.pick([0, 1, 1, 2, 3, 4, 6, 9]);
  let head = n0, gov = n0.rec;
  for (let s = 0; s < steps; s++) {
    const from = R.chance(0.75) ? head : R.pick(nodesL);
    const reason = R.chance(0.6) ? 'voluntary' : 'recovery';
    let to;
    if (R.chance(0.08) && nodesL.length > 1) to = R.pick(nodesL); // cycle candidate
    else {
      const carry = reason === 'voluntary' ? (R.chance(0.85) ? gov : R.pick([null, ...recSeeds])) : R.pick([gov, ...recSeeds, null]);
      to = mkNode(carry); nodesL.push(to);
    }
    const body = { v: 'sigelo/0', typ: 'rotation', id: from.did, next: R.chance(0.95) ? to.did : R.pick(nodesL).did, iat: R.pick(iatPool), reason };
    let signer = from.sec;
    if (reason === 'recovery') { const rk = R.chance(0.8) ? (gov ?? R.pick(recSeeds)) : R.pick(recSeeds); body.recovery_key = pubOf(rk); signer = rk; }
    if (R.chance(0.05)) signer = seed();
    const sigNextBy = R.chance(0.93) ? to.sec : R.pick([from.sec, seed()]);
    if (body.next === body.id) body.next = to.did;
    const r = { body, sig: trySign(signer, body), sig_next: trySign(sigNextBy, body), next_genesis: to.g };
    rotations.push(r);
    if (R.chance(0.1)) rotations.push(R.chance(0.5) ? clone(r) : { ...clone(r), body: { ...clone(body), iat: R.pick(iatPool) } });
    if (R.chance(0.7) && from === head && to !== from) { head = to; if (reason === 'recovery') gov = to.rec; }
  }
  // issuers and attestations
  const worlds = Array.from({ length: R.range(1, 3) }, () => mkNode(R.chance(0.5) ? null : seed()));
  const issuers = worlds.filter(() => R.chance(0.95)).map((w) => w.g);
  if (R.chance(0.1)) issuers.push(n0.g);
  const tPool = [0, NOW - 1, NOW, NOW + 1, P53, 2147483648, 4294967296];
  const attestations = [];
  for (let k = R.int(5); k-- > 0;) {
    const w = worlds.length && R.chance(0.9) ? R.pick(worlds) : n0;
    const iat = R.chance(0.6) ? NOW - 100 : R.pick(tPool);
    const body = { v: 'sigelo/0', typ: 'attestation', iss: w.did, sub: R.chance(0.85) ? R.pick(nodesL).did : R.pick(worlds.concat(n0)).did, iat, exp: R.chance(0.6) ? NOW + 86400 : R.pick([iat + 1, NOW, NOW + 1, P53, iat]),
      ctx: R.chance(0.9) ? 'world.example' : randStr(R).slice(0, 50), admission: R.chance(0.9) ? R.pick(ADM) : R.pick(['Open', 'other', '']), claims: R.chance(0.7) ? { k: R.int(100) } : jsClaims(R) };
    if (R.chance(0.2)) body.admission_by = R.pick(nodesL).did;
    if (R.chance(0.2)) body.admission_cost = R.pick(['5', '0.15', '']);
    attestations.push({ body, sig: trySign(R.chance(0.95) ? w.sec : seed(), body) ?? 'z1' });
  }
  const bindings = [];
  for (let k = R.int(4); k-- > 0;) {
    const n = R.chance(0.9) ? R.pick(nodesL) : R.pick(worlds.concat(n0));
    const method = R.pick(['ed25519-test', 'ed25519-test', 'opaque-test', 'monero', 'other']);
    const asec = seed();
    const iat = R.chance(0.7) ? NOW - 1 : R.pick(tPool);
    const body = { v: 'sigelo/0', typ: 'binding', id: n.did, method, addr: method === 'ed25519-test' ? pubOf(asec) : R.pick(['x', V.vectors.binding_monero.body.addr]), iat, exp: R.chance(0.7) ? NOW + 1 : R.pick([iat, iat + 1, P53]), nonce: nonce() };
    const env = { body, sig_id: trySign(R.chance(0.95) ? n.sec : seed(), body) ?? 'z1' };
    const sa = R.int(4);
    if (sa === 1) env.sig_addr = method === 'ed25519-test' ? trySign(asec, body) : 'SigV2xyz';
    else if (sa === 2) env.sig_addr = trySign(seed(), body);
    else if (sa === 3) env.sig_addr = R.pick([null, 0, [], {}, 'SigV1', '']);
    bindings.push(env);
  }
  // other signed types in the wrong slots
  if (R.chance(0.15)) { const body = { v: 'sigelo/0', typ: R.pick(['challenge', 'invoice', 'binding', 'rotation', 'genesis']), did: n0.did, ctx: 'c', nonce: nonce() }; attestations.push({ body, sig: trySign(n0.sec, body) }); }
  if (R.chance(0.15) && attestations.length) bindings.push({ body: attestations[0].body, sig_id: attestations[0].sig });
  if (R.chance(0.1) && bindings.length) attestations.push({ body: bindings[0].body, sig: bindings[0].sig_id });
  return { v: 'sigelo/0', typ: 'bundle', genesis: n0.g, rotations: R.chance(0.3) ? R.shuffle(rotations) : rotations, bindings, attestations, issuers };
}
function jsClaims(R) {
  const o = {};
  for (let k = R.int(6); k-- > 0;) o[R.chance(0.2) ? randStr(R).slice(0, 8) : R.pick(KEYS)] = R.pick([R.int(1000), randStr(R).slice(0, 30), [[1, [2, [3]]]], null, { a: { b: [] } }, -0, P53]);
  delete o.__proto__; // an own "__proto__" key cannot be made by assignment anyway
  return o;
}
const { sha256: sha256raw } = tsRequire('@noble/hashes/sha2.js');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function bs58(b) { let n = 0n; for (const x of b) n = (n << 8n) | BigInt(x); let s = ''; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } let z = 0; while (z < b.length && b[z] === 0) z++; return '1'.repeat(z) + s; }

// ------------------------------------------------------------------ random JSON for the JCS comparison
function jcsDoc(R) {
  const keyPool = ['', 'a', 'b', 'A', 'aa', 'é', 'é', '～', '𝄞', '😀', '￯', '', '\u007f', '\u0080', '1', '10', '2', '-1', '01',
    '\u0000', '\t', '"', '\\', '/', ' ', 'ü', '퟿', '｡', '\u{10000}', '\u{10fffd}', 'Z', 'z'];
  const gen = (d) => {
    const k = R.int(d > 4 ? 3 : 6);
    if (k === 0) return { t: 'x', s: R.chance(0.7) ? String(R.pick([0, 1, -1, P53, -P53, 1e15, 123456789, -0, 2 ** 31, 2 ** 32, R.int(1e9) - 5e8])) : R.pick(NUMS) };
    if (k === 1) { let s = ''; for (let n = R.int(8); n-- > 0;) s += R.chance(0.3) ? R.pick(keyPool) : String.fromCharCode(R.pick([R.int(0x20), 0x20 + R.int(0x60), 0x7f + R.int(0x80), R.int(0xd800), 0xe000 + R.int(0x1ff0)])); if (R.chance(0.05)) s += R.pick(['\ud800', '\udc00', '﷐', '￿', '🿾']); return { t: 'x', s: strToken(R, s, R.f() * 0.5) }; }
    if (k === 2) return { t: 'x', s: R.pick(['true', 'false', 'null']) };
    if (k === 3) return { t: 'a', v: Array.from({ length: R.int(5) }, () => gen(d + 1)) };
    if (k === 4 && R.chance(0.05)) return nest(R.range(505, 512) - d, { t: 'x', s: '1' }, R.chance(0.5));
    const used = new Set(); const m = [];
    for (let n = R.int(7); n-- > 0;) { let key = R.chance(0.8) ? R.pick(keyPool) : R.pick(keyPool) + R.pick(keyPool); if (used.has(key) && R.chance(0.95)) continue; used.add(key); m.push([strToken(R, key, R.f() * 0.5), gen(d + 1)]); }
    return { t: 'o', m };
  };
  return Buffer.from(tser(gen(0), wsGen(R)), 'utf8');
}

// ------------------------------------------------------------------ one case
function makeCase(i) {
  const R = rng(caseSeed(i));
  const kind = R.pick(KINDS);
  let bytes, now = NOW, ops = [];
  if (kind === 'jcs') return { i, kind, bytes: jcsDoc(R), ops };
  if (kind === 'gen') {
    const b = genBundle(R);
    let tree = toTree(b);
    if (R.chance(0.3)) ops.push(treeMutate(R, tree));
    bytes = Buffer.from(tser(tree, wsGen(R)), 'utf8');
    now = R.chance(0.7) ? NOW : R.pick(NUM_NOW());
  } else if (kind === 'resign') {
    const c = R.pick(corpus);
    let b; try { b = JSON.parse(c.text); } catch { b = null; }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return { i, kind, bytes: Buffer.from(c.text), now: c.now, ops: ['as-is'] };
    const slots = ['attestations', 'bindings', 'rotations'].filter((k) => Array.isArray(b[k]) && b[k].length);
    for (let n = R.range(1, 3); n-- > 0 && slots.length;) {
      const slot = R.pick(slots); const it = R.pick(b[slot]);
      if (!it || typeof it !== 'object' || !it.body || typeof it.body !== 'object') continue;
      jsMutateBody(R, it.body); ops.push('body:' + slot);
      const sec = signerFor(b, slot, it); const sig = sec && trySign(sec, it.body);
      if (sig) { it[slot === 'bindings' ? 'sig_id' : 'sig'] = sig; ops.push('resigned'); }
      if (slot === 'rotations' && it.next_genesis) { const s2 = SECRETS.get(it.next_genesis.key); const sn = s2 && trySign(s2, it.body); if (sn) it.sig_next = sn; }
      if (slot === 'bindings' && it.body.method === 'ed25519-test' && SECRETS.has(it.body.addr)) { const sa = trySign(SECRETS.get(it.body.addr), it.body); if (sa) it.sig_addr = sa; }
    }
    const tree = toTree(b);
    if (R.chance(0.3)) ops.push(treeMutate(R, tree));
    bytes = Buffer.from(tser(tree, wsGen(R)), 'utf8');
    now = R.chance(0.7) ? c.now : R.pick(NUM_NOW());
  } else {
    const c = R.pick(corpus);
    let tree = null;
    try { tree = tparse(c.text); } catch { /* a corpus text that is not JSON (raw_fatal_bad_escape_at_end): bytes only */ }
    if (tree) {
      for (let n = R.pick([1, 1, 1, 2, 3, 5]); n-- > 0;) ops.push(treeMutate(R, tree));
      bytes = Buffer.from(tser(tree, wsGen(R)), 'utf8');
    } else bytes = Buffer.from(c.text, 'utf8');
    if (!tree || R.chance(0.25)) { const [b2, op] = textMutate(R, bytes); bytes = b2; ops.push(op); }
    now = R.chance(0.8) ? c.now : R.pick(NUM_NOW());
  }
  return { i, kind, bytes, now, ops };
}

// ------------------------------------------------------------------ the two sides
function tsSide(c) {
  if (c.kind === 'jcs') {
    let v;
    try { v = parseBytes(c.bytes); } catch (e) { return 'PARSE: ' + e.message; }
    let out;
    try { out = Buffer.from(canonicalize(v), 'utf8').toString('base64'); } catch (e) { return 'CANON: ' + e.message; }
    let si;
    try { si = Buffer.concat([Buffer.from('sigelo\n'), Buffer.from(canonicalizeBody(v), 'utf8')]).toString('base64'); } catch (e) { si = 'ERR ' + e.message; }
    return `OK ${out} ${si}`;
  }
  let v;
  try { v = parseBytes(c.bytes); } catch (e) { return (e.name === 'JcsError' ? 'REJECT: ' : `CRASH ${e.name}: `) + e.message; }
  try { return canonicalize(S.verify(v, c.now)); } catch (e) { return (e.name === 'SigeloError' || e.name === 'JcsError' ? 'REJECT: ' : `CRASH ${e.name}: `) + e.message; }
}
function goDriver(bin) {
  const p = spawn(bin, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const q = [];
  createInterface({ input: p.stdout, crlfDelay: Infinity }).on('line', (l) => q.shift()(Buffer.from(JSON.parse(l).b, 'base64').toString('utf8')));
  p.on('exit', (code) => { while (q.length) q.shift()(`DRIVER EXIT ${code}`); });
  return {
    ask: (c) => new Promise((res) => { q.push(res); p.stdin.write(JSON.stringify({ op: c.kind === 'jcs' ? 'jcs' : 'verify', b64: c.bytes.toString('base64'), now: c.now ?? 0 }) + '\n'); }),
    close: () => p.stdin.end(),
  };
}
function buildDrivers() {
  const dir = path.join(TMP, 'sigelo-fuzz-bin'); mkdirSync(dir, { recursive: true });
  const env = { ...process.env, GOFLAGS: '-mod=mod', GOPROXY: 'off', CGO_ENABLED: '0' };
  const out = { go64: path.join(dir, 'driver64') };
  if (!flag('no32')) out.go32 = path.join(dir, 'driver32');
  for (const [k, bin] of Object.entries(out)) {
    const r = spawnSync('go', ['build', '-o', bin, '.'], { cwd: path.join(ROOT, 'fuzz/go-driver'), env: k === 'go32' ? { ...env, GOARCH: 'arm', GOARM: '7' } : env, stdio: 'inherit' });
    if (r.status !== 0) throw new Error('go build failed for ' + k);
  }
  return out;
}

// ------------------------------------------------------------------ main
const short = (s) => (s.length > 300 ? s.slice(0, 300) + `…(${s.length})` : s);
async function main() {
  if (ONE !== undefined && flag('dump')) { const c = makeCase(Number(ONE)); process.stdout.write(c.bytes); process.stderr.write(`\nkind=${c.kind} now=${c.now} ops=${c.ops.join(',')}\n`); return; }
  const bins = buildDrivers();
  const drivers = Object.fromEntries(Object.entries(bins).map(([k, b]) => [k, goDriver(b)]));
  mkdirSync(OUT, { recursive: true });
  const ids = ONE !== undefined ? [Number(ONE)] : Array.from({ length: CASES }, (_, j) => FROM + j);
  const stats = { cases: 0, byKind: {}, accepted: 0, rejected: 0, diverged: 0, classes: {}, hist: {} };
  const t0 = Date.now();
  for (const i of ids) {
    const c = makeCase(i);
    const pending = Object.entries(drivers).map(([k, d]) => d.ask(c).then((r) => [k, r]));
    const t = tsSide(c);
    const res = Object.fromEntries(await Promise.all(pending));
    stats.cases++; stats.byKind[c.kind] = (stats.byKind[c.kind] ?? 0) + 1;
    if (/^(REJECT|PARSE|CANON)/.test(t)) stats.rejected++; else stats.accepted++;
    const h = /^(REJECT|PARSE|CANON|CRASH)/.test(t) ? t.replace(/ at offset \d+/, '').replace(/did:sigelo:z\w+/g, 'DID').replace(/"[^"]*"/g, '"…"').replace(/\d+/g, 'N').slice(0, 80)
      : c.kind === 'jcs' ? 'OK' + (t.includes(' ERR ') ? ' (no signing input)' : '') : (() => { const r = JSON.parse(t); return `OK chain=${r.chain.length} att=${Object.values(r.attestations).flat().length} rejA=${r.rejected.attestations} bind=${r.bindings.map((b) => b.proof).sort().join('/')} rejB=${r.rejected.bindings}`; })();
    (stats.hist[c.kind] ??= {})[h] = (stats.hist[c.kind][h] ?? 0) + 1;
    const same = Object.values(res).every((r) => r === t);
    if (!same || t.startsWith('CRASH') || Object.values(res).some((r) => /^(PANIC|DRIVER|RESULT)/.test(r))) {
      stats.diverged++;
      const cls = `${c.kind} | ts: ${t.replace(/ at offset \d+/, '').slice(0, 70)} | go: ${res.go64.replace(/ at offset \d+/, '').slice(0, 70)}${res.go32 !== undefined && res.go32 !== res.go64 ? ' | go32 differs' : ''}`;
      stats.classes[cls] = (stats.classes[cls] ?? 0) + 1;
      if (stats.classes[cls] <= 5) {
        writeFileSync(path.join(OUT, `case-${i}.json`), c.bytes);
        writeFileSync(path.join(OUT, `case-${i}.out`), JSON.stringify({ i, seed: SEED, kind: c.kind, now: c.now, ops: c.ops, ts: t, ...res }, null, 1));
      }
      if (ONE !== undefined || stats.classes[cls] === 1) console.log(`DIFF #${i} ${c.kind} now=${c.now} ops=${c.ops.join(',')}\n  ts:   ${short(t)}\n  go64: ${short(res.go64)}${res.go32 !== undefined ? `\n  go32: ${short(res.go32)}` : ''}`);
    } else if (ONE !== undefined) console.log(`SAME #${i} ${c.kind}: ${short(t)}`);
    if (stats.cases % 500 === 0) console.error(`[${stats.cases}/${ids.length}] ${((Date.now() - t0) / 1000).toFixed(0)}s, ${stats.diverged} diverged`);
  }
  Object.values(drivers).forEach((d) => d.close());
  stats.seconds = Math.round((Date.now() - t0) / 1000);
  stats.seed = SEED; stats.from = FROM; stats.kinds = KINDS;
  writeFileSync(path.join(OUT, `summary-${FROM}.json`), JSON.stringify(stats, null, 1));
  const { hist, ...brief } = stats;
  console.log(JSON.stringify(brief, null, 1));
  process.exitCode = stats.diverged ? 1 : 0;
}
await main();
