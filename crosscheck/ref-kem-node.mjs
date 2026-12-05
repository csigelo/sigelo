// SPDX-License-Identifier: MIT
// Batch driver for the THIRD-PARTY oracle node:crypto ML-KEM-768 (OpenSSL 3.5's FIPS 203 code;
// Node 24.7+). Same line protocol as the other drivers. Node has no X-Wing and no derandomized
// encapsulation, so it answers only the ML-KEM half:
//   mlpk  {seed}      encapsulation key of a 64-byte d || z seed (PKCS#8 seed-only form)
//   mldec {seed, ct}  ss (implicit rejection included)
//   mlseal {pk}       encapsulate with OpenSSL's randomness: ct || ss
import { createPrivateKey, createPublicKey, decapsulate, encapsulate } from 'node:crypto';
import { createInterface } from 'node:readline';

// RFC 9935 PrivateKeyInfo, id-alg-ml-kem-768, privateKey = [0] IMPLICIT OCTET STRING (64): the seed
const PKCS8 = Buffer.from('3054020100300b060960864801650304040204428040', 'hex');
const priv = (seed) => createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(seed, 'hex')]), format: 'der', type: 'pkcs8' });
const rawPub = (k) => Buffer.from(k.export({ format: 'jwk' }).pub, 'base64url').toString('hex');

function run(r) {
  switch (r.op) {
    case 'mlpk': return { ok: true, out: rawPub(createPublicKey(priv(r.seed))) };
    case 'mldec': return { ok: true, out: decapsulate(priv(r.seed), Buffer.from(r.ct, 'hex')).toString('hex') };
    case 'mlseal': {
      const pk = createPublicKey({ key: { kty: 'AKP', alg: 'ML-KEM-768', pub: Buffer.from(r.pk, 'hex').toString('base64url') }, format: 'jwk' });
      const { sharedKey, ciphertext } = encapsulate(pk);
      return { ok: true, out: ciphertext.toString('hex') + sharedKey.toString('hex') };
    }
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
