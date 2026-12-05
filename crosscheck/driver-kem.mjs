// SPDX-License-Identifier: MIT
// Batch driver for the KEM sigelo-contact uses: @noble/post-quantum's `ml_kem768_x25519` (X-Wing)
// and `ml_kem768`, at the version apps/contact/package.json pins, installed into .work/kem by
// run.sh from kem/package-lock.json. Same line protocol as driver-ts.mjs.
//   xwpk {seed}  xwenc {pk, eseed} -> ct || ss  xwdec {seed, ct} -> ss
//   xwexp {seed, ct, info, ctx, L}: X-Wing decapsulation, then RFC 9180 §5.1/§5.3 base-mode
//     key schedule (HKDF-SHA256, export-only AEAD 0xFFFF) and Export(ctx, L) — what Go's hpke
//     answers, so the two shared secrets meet without Go exposing its own
//   mlpk {seed}  mlenc {pk, m} -> ct || ss  mldec {seed, ct} -> ss
//   hpkexp {ss, kem, kdf, aead, info} -> exporter_secret (checks this key schedule on the draft's vectors)
//   expss {ss, info, ctx, L}: the xwexp export from a given X-Wing secret (a fixture's ss against Go)
import { createInterface } from 'node:readline';
const NM = new URL('./.work/kem/node_modules/', import.meta.url);
const { ml_kem768_x25519: xwing } = await import(new URL('@noble/post-quantum/hybrid.js', NM));
const { ml_kem768 } = await import(new URL('@noble/post-quantum/ml-kem.js', NM));
const { extract, expand } = await import(new URL('@noble/hashes/hkdf.js', NM));
const { sha256 } = await import(new URL('@noble/hashes/sha2.js', NM));

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s ?? '', 'hex'));
const cat = (...a) => Uint8Array.from(Buffer.concat(a.map((x) => Buffer.from(x))));
const u16 = (n) => Uint8Array.of(n >> 8, n & 255);
const ascii = (s) => new TextEncoder().encode(s);

// RFC 9180 §4, §5.1, §5.3 (mode_base, no PSK), HKDF-SHA256 only.
function exporter(ss, kem, kdf, aead, info) {
  const suite = cat(ascii('HPKE'), u16(kem), u16(kdf), u16(aead));
  const lx = (salt, label, ikm) => extract(sha256, cat(ascii('HPKE-v1'), suite, ascii(label), ikm), salt);
  const le = (prk, label, inf, L) => expand(sha256, prk, cat(u16(L), ascii('HPKE-v1'), suite, ascii(label), inf), L);
  const ctx = cat(Uint8Array.of(0), lx(new Uint8Array(0), 'psk_id_hash', new Uint8Array(0)), lx(new Uint8Array(0), 'info_hash', info));
  const secret = lx(ss, 'secret', new Uint8Array(0));
  return { secret: le(secret, 'exp', ctx, 32), le };
}

function run(r) {
  switch (r.op) {
    case 'xwpk': return { ok: true, out: hex(xwing.keygen(unhex(r.seed)).publicKey) };
    case 'xwenc': { const e = xwing.encapsulate(unhex(r.pk), unhex(r.eseed)); return { ok: true, out: hex(e.cipherText) + hex(e.sharedSecret) }; }
    case 'xwdec': return { ok: true, out: hex(xwing.decapsulate(unhex(r.ct), xwing.keygen(unhex(r.seed)).secretKey)) };
    case 'xwexp': {
      const ss = xwing.decapsulate(unhex(r.ct), xwing.keygen(unhex(r.seed)).secretKey);
      const { secret, le } = exporter(ss, 0x647a, 0x0001, 0xffff, unhex(r.info));
      return { ok: true, out: hex(le(secret, 'sec', unhex(r.ctx), r.L)) };
    }
    case 'expss': {
      const { secret, le } = exporter(unhex(r.ss), 0x647a, 0x0001, 0xffff, unhex(r.info));
      return { ok: true, out: hex(le(secret, 'sec', unhex(r.ctx), r.L)) };
    }
    case 'hpkexp': return { ok: true, out: hex(exporter(unhex(r.ss), r.kem, r.kdf, r.aead, unhex(r.info)).secret) };
    case 'mlpk': return { ok: true, out: hex(ml_kem768.keygen(unhex(r.seed)).publicKey) };
    case 'mlenc': { const e = ml_kem768.encapsulate(unhex(r.pk), unhex(r.m)); return { ok: true, out: hex(e.cipherText) + hex(e.sharedSecret) }; }
    case 'mldec': return { ok: true, out: hex(ml_kem768.decapsulate(unhex(r.ct), ml_kem768.keygen(unhex(r.seed)).secretKey)) };
  }
  return { ok: false, err: 'unknown op ' + r.op };
}

const out = [];
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  let a;
  try { a = run(JSON.parse(line)); } catch (e) { a = { ok: false, err: String(e?.message ?? e) }; }
  out.push(JSON.stringify(a));
}
if (out.length) process.stdout.write(out.join('\n') + '\n');
