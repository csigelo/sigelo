// SPDX-License-Identifier: MIT
// accept/test.mjs — drives running accept servers with a real sigelo agent (the sigelo-agent CLI:
// SIGELO_AGENT_CLI, else apps/agent's in a tree that holds it) and, for the stolen-old-key case, the
// ts library. Run by test.sh.
//   node accept/test.mjs <name>=<base url> ...
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { did, keygen, rotate, sign } from '../ts/dist/sigelo.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = process.env.SIGELO_AGENT_CLI || join(HERE, '../apps/agent/dist/cli.js');
const tmp = mkdtempSync(join(tmpdir(), 'sigelo-accept-'));
process.on('exit', () => rmSync(tmp, { recursive: true, force: true }));
let fails = 0;
const ok = (c, m) => { console.log(`${c ? 'PASS' : 'FAIL'} ${m}`); if (!c) fails++; };

// SPEC §12.1: a DID is z + 32 to 44 base58 digits; the drop-in's and the pass door's DID checks follow the ABNF.
{ const { challenge: ch } = await import('./node/sigelo-accept.mjs'), { isDid } = await import('./pass/clearance.mjs');
  const d = (n) => 'did:sigelo:z' + '2'.repeat(n), takes = (n) => { try { ch(d(n), 'x'); return true; } catch { return false; } };
  ok(takes(32) && takes(44) && !takes(31) && !takes(45), 'node drop-in: a DID of 32 and 44 digits is taken, 31 and 45 refused (§12.1 ABNF)');
  ok(isDid(d(32)) && isDid(d(44)) && !isDid(d(31)) && !isDid(d(45)), 'pass door: isDid follows the §12.1 ABNF (32 to 44 digits)'); }

// Agents: A and B fresh, R rotated once (its current DID is not its first), all through the CLI.
const agent = (name) => {
  const env = { ...process.env, SIGELO_IDENTITY: join(tmp, `${name}.local.json`) };
  const run = (...a) => JSON.parse(execFileSync('node', [CLI, ...a], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }));
  run('init', '--no-recovery');
  return { run, get did() { return run('whoami').did; }, bundle: () => run('bundle'), genesis: () => run('whoami').genesis, sign: (c) => run('sign-challenge', JSON.stringify(c)).sig };
};
const A = agent('a'), B = agent('b'), R = agent('r');
R.run('rotate');
ok(R.did !== R.run('whoami').chain[0], 'agent R rotated: its current DID is not its first');
// S: the stolen-old-key case, built with the library because the CLI rightly refuses to sign for a DID that is not current.
const rc = 'sha256:' + '0'.repeat(64), s0 = keygen({ recovery: rc }), s1 = keygen({ recovery: rc });
const S = { old: did(s0.genesis), bundle: { v: 'sigelo/0', typ: 'bundle', genesis: s0.genesis, bindings: [], attestations: [], issuers: [],
  rotations: [rotate({ genesis: s0.genesis, next_genesis: s1.genesis, iat: Math.floor(Date.now() / 1000) - 60, reason: 'key', secret: s0.secret, next_secret: s1.secret })] } };

const get = async (base, d) => { const r = await fetch(`${base}/sigelo/challenge?did=${encodeURIComponent(d)}`); return r.ok ? r.json() : null; };
const post = async (base, body) => { const r = await fetch(`${base}/sigelo/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { status: r.status, did: j?.did, text: t.trim() }; };
const postRaw = async (base, text) => { const r = await fetch(`${base}/sigelo/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: text });
  const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { status: r.status, did: j?.did, text: t.trim() }; };
const splice1 = (text, from, to) => { if (text.split(from).length !== 2) throw new Error(`splice point ${from} not unique`); return text.replace(from, to); };
const accepted = (r, d) => r.status === 200 && r.did === d;
const why = (r) => ` (${r.status} ${r.text.slice(0, 90)})`;
const flip = (sig) => sig.slice(0, -2) + (sig.at(-2) === 'A' ? 'B' : 'A') + sig.at(-1);

for (const arg of process.argv.slice(2)) {
  const [name, base] = arg.split('=');
  for (let t = 0; t < 100 && !(await fetch(base + '/sigelo/challenge?did=x').then(() => true, () => false)); t++) await new Promise((r) => setTimeout(r, 100));
  const login = async (who, c, extra = {}) => post(base, { challenge: c, did: who.did, sig: who.sign(c), bundle: who.bundle(), ...extra });
  let c = await get(base, A.did), r;
  ok(c && Object.keys(c).sort().join() === 'ctx,did,nonce,typ,v' && c.typ === 'challenge' && c.did === A.did, `${name}: GET /sigelo/challenge is a five-field §5.2 challenge`);
  const body = { challenge: c, did: A.did, sig: A.sign(c), bundle: A.bundle() };
  ok(accepted(r = await post(base, body), A.did), `${name}: agent A's bundle + sign-challenge answer → accepted` + why(r));
  ok(!accepted(r = await post(base, body), A.did), `${name}: the same answer replayed → rejected` + why(r));
  c = await get(base, A.did);
  ok(!accepted(r = await post(base, { challenge: c, did: A.did, sig: flip(A.sign(c)), bundle: A.bundle() }), A.did), `${name}: tampered sig → rejected` + why(r));
  c = await get(base, A.did);
  ok(!accepted(r = await post(base, { challenge: c, did: A.did, sig: A.sign(c), bundle: B.bundle() }), A.did), `${name}: A's answer with B's bundle (current DID ≠ did) → rejected` + why(r));
  c = await get(base, S.old);
  ok(!accepted(r = await post(base, { challenge: c, did: S.old, sig: sign(s0.secret, c), bundle: S.bundle }), S.old), `${name}: a rotated-away DID signing with its old key → rejected` + why(r));
  ok(accepted(r = await login(R, await get(base, R.did)), R.did), `${name}: agent R after a rotation → accepted under its current key` + why(r));
  ok(accepted(r = await login(A, await get(base, A.did), { bundle: A.genesis() }), A.did), `${name}: agent A with its genesis instead of a bundle → accepted` + why(r));
  c = await get(base, A.did);
  const forged = { ...c, nonce: c.nonce.slice(0, -1) + (c.nonce.at(-1) === 'A' ? 'B' : 'A') };
  ok(!accepted(r = await post(base, { challenge: forged, did: A.did, sig: A.sign(forged), bundle: A.bundle() }), A.did), `${name}: a challenge it never issued → rejected` + why(r));
  c = await get(base, A.did);
  ok(!accepted(r = await post(base, { challenge: c, did: B.did, sig: B.sign({ ...c, did: B.did }), bundle: B.bundle() }), B.did), `${name}: B answering a challenge issued to A → rejected` + why(r));
  // SPEC §3: the login reads the request TEXT. A lenient parser keeps the last duplicate key and reads 1.0 as 1, and lets in what a strict verifier refuses.
  c = await get(base, A.did);
  const dupText = splice1(JSON.stringify({ challenge: c, did: A.did, sig: A.sign(c), bundle: A.bundle() }), '"bundle":{"v":"sigelo/0"', '"bundle":{"v":"sigelo/1","v":"sigelo/0"');
  ok(!accepted(r = await postRaw(base, dupText), A.did), `${name}: a duplicate key in the bundle text → rejected` + why(r));
  c = await get(base, R.did);
  const rb = R.bundle(), iat = `"iat":${rb.rotations[0].body.iat}`;
  const fracText = splice1(JSON.stringify({ challenge: c, did: R.did, sig: R.sign(c), bundle: rb }), iat, `${iat}.0`);
  ok(!accepted(r = await postRaw(base, fracText), R.did), `${name}: a rotation iat spelled ${rb.rotations[0].body.iat}.0 → rejected` + why(r));
  c = await get(base, A.did);
  ok(!accepted(r = await postRaw(base, JSON.stringify({ challenge: c, did: A.did, sig: A.sign(c), bundle: A.bundle() }).replace('{"challenge"', '{"did":"x","challenge"')), A.did),
    `${name}: a duplicate key in the request body → rejected` + why(r));
}

// The README shows the Express and Flask examples verbatim (the Go one is linked).
const readme = readFileSync(join(HERE, 'README.md'), 'utf8');
for (const f of ['node/example.mjs', 'python/example.py'])
  ok(readme.includes(readFileSync(join(HERE, f), 'utf8').trim()), `README.md shows ${f} verbatim`);
console.log(fails ? `FAILURES: ${fails}` : 'ALL PASS');
process.exit(fails ? 1 : 0);
