// SPDX-License-Identifier: MIT
// One input through ts and both Go drivers (built by fuzz.mjs): node fuzz/one.mjs <file|-> [now] [--jcs]
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import * as S from '../ts/dist/sigelo.js';
import { canonicalize, canonicalizeBody, parseBytes } from '../ts/dist/jcs.js';
const [file, nowArg] = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const jcs = process.argv.includes('--jcs');
const bytes = readFileSync(file === '-' ? 0 : file);
const now = Number(nowArg ?? 1757289600);
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
let t;
if (jcs) {
  try { const v = parseBytes(bytes); try { const c = canonicalize(v); let si; try { si = b64('sigelo\n' + canonicalizeBody(v)); } catch (e) { si = 'ERR ' + e.message; } t = `OK ${b64(c)} ${si}`; } catch (e) { t = 'CANON: ' + e.message; } } catch (e) { t = 'PARSE: ' + e.message; }
} else {
  try { t = canonicalize(S.verify(parseBytes(bytes), now)); } catch (e) { t = (e.name === 'SigeloError' || e.name === 'JcsError' ? 'REJECT: ' : `CRASH ${e.name}: `) + e.message; }
}
console.log('ts:  ', t.slice(0, 400));
const dir = path.join(process.env.TMPDIR || '/tmp', 'sigelo-fuzz-bin');
for (const d of ['driver64', 'driver32']) {
  const r = spawnSync(path.join(dir, d), { input: JSON.stringify({ op: jcs ? 'jcs' : 'verify', b64: bytes.toString('base64'), now }) + '\n', maxBuffer: 1 << 30 });
  const g = r.stdout.length ? Buffer.from(JSON.parse(r.stdout.toString()).b, 'base64').toString() : `exit ${r.status} ${r.stderr}`;
  console.log(d === 'driver64' ? 'go64:' : 'go32:', g === t ? '(same)' : g.slice(0, 400));
}
