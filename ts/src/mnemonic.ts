// SPDX-License-Identifier: MIT
/**
 * Monero's 25 words in all twelve of its languages (MONERO.md §2; design/words-l10n.md (b)). The
 * encoding is electrum-words.cpp's (monero 46d789f; src/keys.ts gives the line numbers): each 4-byte
 * little-endian chunk becomes three indices into a 1626-word list, the same indices in every
 * language, and the 25th word repeats word crc32(prefixes) % 24, where the prefixes are the LIST'S OWN
 * first k code points of each of the 24 (k = the list's unique prefix length: 1 Chinese, 3 English and
 * Japanese, 4 the rest), concatenated and hashed as UTF-8 bytes (create_checksum_index hashes
 * `trimmed_word_map`'s keys, not what was typed; boost::crc_32_type is the IEEE CRC-32).
 *
 * Decoding is stricter than Monero's, on purpose:
 * - a word is the whole word or exactly its k-letter prefix (wallet2 takes any word that merely
 *   starts with a prefix: "loyalty" for "loyal");
 * - EVERY list is tried. wallet2 takes the first list, in a fixed order, whose prefixes match and
 *   whose checksum holds; about 1 in 10,000 random French or Italian seeds also pass as English that
 *   way, and restore another wallet. Here two lists that both decode are a `MnemonicAmbiguous` naming
 *   them, and the caller asks the person (the CLI: `--lang`); a language hint tries that list alone,
 *   as Monero's explicit language does;
 * - the input is compared after the FOLD table below (lower case and the canonical decomposition, so
 *   NFC, NFD and capitals all match: the German list capitalises nouns), split on any Unicode space
 *   (U+3000 from a Japanese keyboard). The Latin-script lists also match with the accents dropped
 *   ("acido", "Asthetik"): no two prefixes of one list collide then (src/test.ts checks it). Russian is
 *   not folded: таинство and тайна would collide;
 * - a word mixing Latin, Cyrillic or Greek letters is refused by its position (a Latin "a" in a
 *   Russian word), never matched.
 * go/mnemonic.go is this file line for line: the same table, the same order, the same messages.
 *
 * It imports nothing but the lists, so a page can load it alone (apps/gtk/web/seed-check.mjs);
 * it throws `MnemonicError`, which src/keys.ts rethrows as a SigeloError (`MnemonicAmbiguous` for a tie).
 */
import { MONERO_WORDS } from './monero-words.js';
import {
  MONERO_WORDS_DE, MONERO_WORDS_EO, MONERO_WORDS_ES, MONERO_WORDS_FR, MONERO_WORDS_IT, MONERO_WORDS_JA, MONERO_WORDS_JBO,
  MONERO_WORDS_NL, MONERO_WORDS_PT, MONERO_WORDS_RU, MONERO_WORDS_ZH,
} from './monero-wordlists.js';

/** One Monero list: `code` (sigelo's, for --lang), Monero's own `name` and English name, the prefix length k. */
export interface MnemonicLanguage {
  readonly code: string; readonly name: string; readonly english: string; readonly prefix: number;
  readonly latin: boolean; readonly words: readonly string[];
}
const L = (code: string, name: string, english: string, prefix: number, latin: boolean, words: readonly string[]): MnemonicLanguage =>
  Object.freeze({ code, name, english, prefix, latin, words });
/** The twelve lists in Monero's detection order (electrum-words.cpp find_seed_language); `english_old` is never offered. */
export const MNEMONIC_LANGUAGES: readonly MnemonicLanguage[] = Object.freeze([
  L('zh', '简体中文 (中国)', 'Chinese (simplified)', 1, false, MONERO_WORDS_ZH),
  L('en', 'English', 'English', 3, true, MONERO_WORDS),
  L('nl', 'Nederlands', 'Dutch', 4, true, MONERO_WORDS_NL),
  L('fr', 'Français', 'French', 4, true, MONERO_WORDS_FR),
  L('es', 'Español', 'Spanish', 4, true, MONERO_WORDS_ES),
  L('de', 'Deutsch', 'German', 4, true, MONERO_WORDS_DE),
  L('it', 'Italiano', 'Italian', 4, true, MONERO_WORDS_IT),
  L('pt', 'Português', 'Portuguese', 4, true, MONERO_WORDS_PT),
  L('ja', '日本語', 'Japanese', 3, false, MONERO_WORDS_JA),
  L('ru', 'Русский', 'Russian', 4, false, MONERO_WORDS_RU),
  L('eo', 'Esperanto', 'Esperanto', 4, true, MONERO_WORDS_EO),
  L('jbo', 'Lojban', 'Lojban', 4, true, MONERO_WORDS_JBO),
]);
/** The --lang values, in the order above. */
export const MNEMONIC_CODES: readonly string[] = Object.freeze(MNEMONIC_LANGUAGES.map((l) => l.code));

/** The list for a --lang code; anything else is a rejection naming the codes. */
export function mnemonicLanguage(code: string): MnemonicLanguage {
  const l = MNEMONIC_LANGUAGES.find((x) => x.code === code);
  if (!l) throw new MnemonicError(`mnemonic: unknown language ${JSON.stringify(code)} (one of ${MNEMONIC_CODES.join(' ')})`);
  return l;
}

/** A refusal. `candidates` (codes) only when more than one list decodes the words with a valid checksum: ask the person which. */
export class MnemonicError extends Error {
  readonly code?: string;
  constructor(message: string, readonly candidates?: readonly string[]) {
    super(message);
    if (candidates) this.code = 'mnemonic_ambiguous';
  }
}
const ambiguous = (candidates: readonly string[]): MnemonicError => new MnemonicError(
  `mnemonic: these words are valid in more than one Monero language: ${candidates.map((c) => `${mnemonicLanguage(c).name} (${c})`).join(', ')}; say which (--lang ${candidates.join('|')})`, candidates);

// ---------------------------------------------------------------- normalisation

const FOLD: ReadonlyMap<number, readonly number[]> = new Map(foldTable().split(/\s+/).map((e) => {
  const [cp, to] = e.split(':') as [string, string];
  return [parseInt(cp, 16), to.split('.').map((h) => parseInt(h, 16))];
}));
/** Unicode White_Space, plus U+FEFF (a pasted byte-order mark): what separates words. */
const isSpace = (c: number): boolean => (c >= 0x9 && c <= 0xd) || c === 0x20 || c === 0x85 || c === 0xa0 || c === 0x1680 ||
  (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
const isMark = (c: number): boolean => c >= 0x300 && c <= 0x36f;
const fold = (w: string): number[] => [...w].flatMap((ch) => FOLD.get(ch.codePointAt(0)!) ?? [ch.codePointAt(0)!]);
/** The comparison key of a word in a list: folded, and for a Latin-script list without its accents. */
const key = (cps: number[], latin: boolean): string => String.fromCodePoint(...(latin ? cps.filter((c) => !isMark(c)) : cps));
const prefixOf = (w: string, k: number): string => [...w].slice(0, k).join('');
function script(c: number): string | null {
  if ((c >= 0x61 && c <= 0x7a) || (c >= 0xc0 && c <= 0x24f && c !== 0xd7 && c !== 0xf7) || (c >= 0x1e00 && c <= 0x1eff)) return 'Latin';
  if (c >= 0x370 && c <= 0x3ff) return 'Greek';
  if (c >= 0x400 && c <= 0x4ff) return 'Cyrillic';
  return null;
}

/** The input's words, as typed and folded (code points); refuses a word that mixes alphabets, by position. */
function words(text: string): { raw: string; cps: number[] }[] {
  const out: { raw: string; cps: number[] }[] = [];
  let cur = '';
  for (const ch of String(text)) {
    if (isSpace(ch.codePointAt(0)!)) { if (cur) out.push({ raw: cur, cps: fold(cur) }); cur = ''; } else cur += ch;
  }
  if (cur) out.push({ raw: cur, cps: fold(cur) });
  out.forEach((w, i) => {
    const seen = [...new Set(w.cps.map(script).filter((s) => s !== null))];
    if (seen.length > 1) throw new MnemonicError(`mnemonic: word ${i + 1} mixes alphabets (${seen.join(' and ')})`);
  });
  return out;
}

/** Per list, built on first use: comparison key -> index, for the whole word and for its prefix; the prefixes as Monero hashes them. */
const PREPARED = new Map<string, { map: Map<string, number>; prefixes: string[] }>();
function prepared(l: MnemonicLanguage): { map: Map<string, number>; prefixes: string[] } {
  let p = PREPARED.get(l.code);
  if (!p) {
    const map = new Map<string, number>(), prefixes = l.words.map((w) => prefixOf(w, l.prefix));
    l.words.forEach((w, i) => { map.set(key(fold(w), l.latin), i); map.set(key(fold(prefixes[i]!), l.latin), i); });
    p = { map, prefixes };
    PREPARED.set(l.code, p);
  }
  return p;
}

/** The codes of the lists holding `word` (whole or exactly its prefix, folded as above): a live check, word by word. */
export function listsOf(word: string): string[] {
  const cps = fold(word.trim());
  return MNEMONIC_LANGUAGES.filter((l) => prepared(l).map.has(key(cps, l.latin))).map((l) => l.code);
}

// ---------------------------------------------------------------- encoding

/** IEEE CRC-32 (reflected, poly 0xEDB88320, init and xorout 0xFFFFFFFF) over bytes, as boost::crc_32_type. */
function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (const x of b) {
    c ^= x;
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}
/** create_checksum_index: crc32 of the UTF-8 bytes of the list's own prefixes of the 24, modulo 24. */
const checksumIndex = (l: MnemonicLanguage, idx: number[]): number =>
  crc32(new TextEncoder().encode(idx.map((i) => prepared(l).prefixes[i]!).join(''))) % idx.length;

/** 32 bytes -> 25 words of list `lang` (default English), exactly as bytes_to_words. No canonicality check. */
export function encodeWords(b: Uint8Array, lang = 'en'): string {
  const l = mnemonicLanguage(lang), N = l.words.length;
  if (b.length !== 32) throw new MnemonicError(`mnemonic: seed must be 32 bytes, got ${b.length}`);
  const idx: number[] = [];
  for (let i = 0; i < 32; i += 4) {
    const x = (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0, q = Math.floor(x / N);
    const w1 = x % N, w2 = (q + w1) % N;
    idx.push(w1, w2, (Math.floor(q / N) + w2) % N);
  }
  return [...idx, idx[checksumIndex(l, idx)]!].map((i) => l.words[i]!).join(' ');
}

// ---------------------------------------------------------------- decoding

/** 25 words -> { seed, lang }: every list tried (or only `lang`), checksum enforced, a tie refused as MnemonicAmbiguous. */
export function decodeWords(text: string, lang?: string): { seed: Uint8Array; lang: string } {
  const lists = lang === undefined ? MNEMONIC_LANGUAGES : [mnemonicLanguage(lang)];
  const ws = words(text);
  if (ws.length !== 25) throw new MnemonicError(`mnemonic: expected 25 words, got ${ws.length}`);
  const found: { seed: Uint8Array; lang: string }[] = [];
  let overflow: string | null = null, checksum = false, best: { l: MnemonicLanguage; n: number; miss: number } | null = null;
  for (const l of lists) {
    const { map } = prepared(l), N = l.words.length;
    const idx = ws.map((w) => map.get(key(w.cps, l.latin)));
    const n = idx.filter((i) => i !== undefined).length;
    if (n < 25) {
      if (best === null || n > best.n) best = { l, n, miss: idx.findIndex((i) => i === undefined) };
      continue;
    }
    const all = idx as number[], last = all.pop()!;
    if (all[checksumIndex(l, all)] !== last) { checksum = true; continue; }
    const out = new Uint8Array(32);
    let bad = -1;
    for (let t = 0; t < 8 && bad < 0; t++) {
      const [w1, w2, w3] = [all[3 * t]!, all[3 * t + 1]!, all[3 * t + 2]!];
      const x = w1 + N * ((N - w1 + w2) % N) + N * N * ((N - w2 + w3) % N);
      if (x >= 2 ** 32) bad = t;
      else for (let j = 0; j < 4; j++) out[4 * t + j] = (x >>> (8 * j)) & 0xff;
    }
    if (bad >= 0) { overflow ??= `mnemonic: words ${3 * bad + 1}-${3 * bad + 3} are not a Monero seed encoding (electrum-words.cpp:326)`; out.fill(0); continue; }
    found.push({ seed: out, lang: l.code });
  }
  if (found.length === 1) return found[0]!;
  if (found.length > 1) {
    for (const f of found) f.seed.fill(0);
    throw ambiguous(found.map((f) => f.lang));
  }
  if (overflow !== null) throw new MnemonicError(overflow);
  if (checksum) throw new MnemonicError('mnemonic: checksum mismatch (the 25th word)');
  const miss = ws[best!.miss]!.raw;
  if (best!.n === 0 && lists.length > 1) throw new MnemonicError(`mnemonic: ${JSON.stringify(miss)} is not in any Monero wordlist`);
  throw new MnemonicError(`mnemonic: ${JSON.stringify(miss)} is not in the Monero ${best!.l.english} wordlist`);
}

/**
 * FOLD: code point -> its lower-cased canonical decomposition (hex), for every assigned code point of
 * Basic Latin A-Z, Latin-1 Supplement and Extended-A/B, Cyrillic, Latin Extended Additional, the Kelvin and
 * Angstrom signs and the kana where that differs from the code point itself; anything else compares as typed.
 * Generated with String.prototype.normalize("NFD") and toLowerCase (src/test.ts regenerates and compares it;
 * go/mnemonic.go holds the same text, its SHA-256 pinned in both). A function, so it is defined before use.
 */
export function foldTable(): string {
  return `41:61 42:62 43:63 44:64 45:65 46:66 47:67 48:68 49:69 4a:6a 4b:6b 4c:6c 4d:6d 4e:6e 4f:6f 50:70
51:71 52:72 53:73 54:74 55:75 56:76 57:77 58:78 59:79 5a:7a c0:61.300 c1:61.301 c2:61.302 c3:61.303
c4:61.308 c5:61.30a c6:e6 c7:63.327 c8:65.300 c9:65.301 ca:65.302 cb:65.308 cc:69.300 cd:69.301
ce:69.302 cf:69.308 d0:f0 d1:6e.303 d2:6f.300 d3:6f.301 d4:6f.302 d5:6f.303 d6:6f.308 d8:f8
d9:75.300 da:75.301 db:75.302 dc:75.308 dd:79.301 de:fe e0:61.300 e1:61.301 e2:61.302 e3:61.303
e4:61.308 e5:61.30a e7:63.327 e8:65.300 e9:65.301 ea:65.302 eb:65.308 ec:69.300 ed:69.301 ee:69.302
ef:69.308 f1:6e.303 f2:6f.300 f3:6f.301 f4:6f.302 f5:6f.303 f6:6f.308 f9:75.300 fa:75.301 fb:75.302
fc:75.308 fd:79.301 ff:79.308 100:61.304 101:61.304 102:61.306 103:61.306 104:61.328 105:61.328
106:63.301 107:63.301 108:63.302 109:63.302 10a:63.307 10b:63.307 10c:63.30c 10d:63.30c 10e:64.30c
10f:64.30c 110:111 112:65.304 113:65.304 114:65.306 115:65.306 116:65.307 117:65.307 118:65.328
119:65.328 11a:65.30c 11b:65.30c 11c:67.302 11d:67.302 11e:67.306 11f:67.306 120:67.307 121:67.307
122:67.327 123:67.327 124:68.302 125:68.302 126:127 128:69.303 129:69.303 12a:69.304 12b:69.304
12c:69.306 12d:69.306 12e:69.328 12f:69.328 130:69.307 132:133 134:6a.302 135:6a.302 136:6b.327
137:6b.327 139:6c.301 13a:6c.301 13b:6c.327 13c:6c.327 13d:6c.30c 13e:6c.30c 13f:140 141:142
143:6e.301 144:6e.301 145:6e.327 146:6e.327 147:6e.30c 148:6e.30c 14a:14b 14c:6f.304 14d:6f.304
14e:6f.306 14f:6f.306 150:6f.30b 151:6f.30b 152:153 154:72.301 155:72.301 156:72.327 157:72.327
158:72.30c 159:72.30c 15a:73.301 15b:73.301 15c:73.302 15d:73.302 15e:73.327 15f:73.327 160:73.30c
161:73.30c 162:74.327 163:74.327 164:74.30c 165:74.30c 166:167 168:75.303 169:75.303 16a:75.304
16b:75.304 16c:75.306 16d:75.306 16e:75.30a 16f:75.30a 170:75.30b 171:75.30b 172:75.328 173:75.328
174:77.302 175:77.302 176:79.302 177:79.302 178:79.308 179:7a.301 17a:7a.301 17b:7a.307 17c:7a.307
17d:7a.30c 17e:7a.30c 181:253 182:183 184:185 186:254 187:188 189:256 18a:257 18b:18c 18e:1dd
18f:259 190:25b 191:192 193:260 194:263 196:269 197:268 198:199 19c:26f 19d:272 19f:275 1a0:6f.31b
1a1:6f.31b 1a2:1a3 1a4:1a5 1a6:280 1a7:1a8 1a9:283 1ac:1ad 1ae:288 1af:75.31b 1b0:75.31b 1b1:28a
1b2:28b 1b3:1b4 1b5:1b6 1b7:292 1b8:1b9 1bc:1bd 1c4:1c6 1c5:1c6 1c7:1c9 1c8:1c9 1ca:1cc 1cb:1cc
1cd:61.30c 1ce:61.30c 1cf:69.30c 1d0:69.30c 1d1:6f.30c 1d2:6f.30c 1d3:75.30c 1d4:75.30c
1d5:75.308.304 1d6:75.308.304 1d7:75.308.301 1d8:75.308.301 1d9:75.308.30c 1da:75.308.30c
1db:75.308.300 1dc:75.308.300 1de:61.308.304 1df:61.308.304 1e0:61.307.304 1e1:61.307.304 1e2:e6.304
1e3:e6.304 1e4:1e5 1e6:67.30c 1e7:67.30c 1e8:6b.30c 1e9:6b.30c 1ea:6f.328 1eb:6f.328 1ec:6f.328.304
1ed:6f.328.304 1ee:292.30c 1ef:292.30c 1f0:6a.30c 1f1:1f3 1f2:1f3 1f4:67.301 1f5:67.301 1f6:195
1f7:1bf 1f8:6e.300 1f9:6e.300 1fa:61.30a.301 1fb:61.30a.301 1fc:e6.301 1fd:e6.301 1fe:f8.301
1ff:f8.301 200:61.30f 201:61.30f 202:61.311 203:61.311 204:65.30f 205:65.30f 206:65.311 207:65.311
208:69.30f 209:69.30f 20a:69.311 20b:69.311 20c:6f.30f 20d:6f.30f 20e:6f.311 20f:6f.311 210:72.30f
211:72.30f 212:72.311 213:72.311 214:75.30f 215:75.30f 216:75.311 217:75.311 218:73.326 219:73.326
21a:74.326 21b:74.326 21c:21d 21e:68.30c 21f:68.30c 220:19e 222:223 224:225 226:61.307 227:61.307
228:65.327 229:65.327 22a:6f.308.304 22b:6f.308.304 22c:6f.303.304 22d:6f.303.304 22e:6f.307
22f:6f.307 230:6f.307.304 231:6f.307.304 232:79.304 233:79.304 23a:2c65 23b:23c 23d:19a 23e:2c66
241:242 243:180 244:289 245:28c 246:247 248:249 24a:24b 24c:24d 24e:24f 400:435.300 401:435.308
402:452 403:433.301 404:454 405:455 406:456 407:456.308 408:458 409:459 40a:45a 40b:45b 40c:43a.301
40d:438.300 40e:443.306 40f:45f 410:430 411:431 412:432 413:433 414:434 415:435 416:436 417:437
418:438 419:438.306 41a:43a 41b:43b 41c:43c 41d:43d 41e:43e 41f:43f 420:440 421:441 422:442 423:443
424:444 425:445 426:446 427:447 428:448 429:449 42a:44a 42b:44b 42c:44c 42d:44d 42e:44e 42f:44f
439:438.306 450:435.300 451:435.308 453:433.301 457:456.308 45c:43a.301 45d:438.300 45e:443.306
460:461 462:463 464:465 466:467 468:469 46a:46b 46c:46d 46e:46f 470:471 472:473 474:475 476:475.30f
477:475.30f 478:479 47a:47b 47c:47d 47e:47f 480:481 48a:48b 48c:48d 48e:48f 490:491 492:493 494:495
496:497 498:499 49a:49b 49c:49d 49e:49f 4a0:4a1 4a2:4a3 4a4:4a5 4a6:4a7 4a8:4a9 4aa:4ab 4ac:4ad
4ae:4af 4b0:4b1 4b2:4b3 4b4:4b5 4b6:4b7 4b8:4b9 4ba:4bb 4bc:4bd 4be:4bf 4c0:4cf 4c1:436.306
4c2:436.306 4c3:4c4 4c5:4c6 4c7:4c8 4c9:4ca 4cb:4cc 4cd:4ce 4d0:430.306 4d1:430.306 4d2:430.308
4d3:430.308 4d4:4d5 4d6:435.306 4d7:435.306 4d8:4d9 4da:4d9.308 4db:4d9.308 4dc:436.308 4dd:436.308
4de:437.308 4df:437.308 4e0:4e1 4e2:438.304 4e3:438.304 4e4:438.308 4e5:438.308 4e6:43e.308
4e7:43e.308 4e8:4e9 4ea:4e9.308 4eb:4e9.308 4ec:44d.308 4ed:44d.308 4ee:443.304 4ef:443.304
4f0:443.308 4f1:443.308 4f2:443.30b 4f3:443.30b 4f4:447.308 4f5:447.308 4f6:4f7 4f8:44b.308
4f9:44b.308 4fa:4fb 4fc:4fd 4fe:4ff 1e00:61.325 1e01:61.325 1e02:62.307 1e03:62.307 1e04:62.323
1e05:62.323 1e06:62.331 1e07:62.331 1e08:63.327.301 1e09:63.327.301 1e0a:64.307 1e0b:64.307
1e0c:64.323 1e0d:64.323 1e0e:64.331 1e0f:64.331 1e10:64.327 1e11:64.327 1e12:64.32d 1e13:64.32d
1e14:65.304.300 1e15:65.304.300 1e16:65.304.301 1e17:65.304.301 1e18:65.32d 1e19:65.32d 1e1a:65.330
1e1b:65.330 1e1c:65.327.306 1e1d:65.327.306 1e1e:66.307 1e1f:66.307 1e20:67.304 1e21:67.304
1e22:68.307 1e23:68.307 1e24:68.323 1e25:68.323 1e26:68.308 1e27:68.308 1e28:68.327 1e29:68.327
1e2a:68.32e 1e2b:68.32e 1e2c:69.330 1e2d:69.330 1e2e:69.308.301 1e2f:69.308.301 1e30:6b.301
1e31:6b.301 1e32:6b.323 1e33:6b.323 1e34:6b.331 1e35:6b.331 1e36:6c.323 1e37:6c.323 1e38:6c.323.304
1e39:6c.323.304 1e3a:6c.331 1e3b:6c.331 1e3c:6c.32d 1e3d:6c.32d 1e3e:6d.301 1e3f:6d.301 1e40:6d.307
1e41:6d.307 1e42:6d.323 1e43:6d.323 1e44:6e.307 1e45:6e.307 1e46:6e.323 1e47:6e.323 1e48:6e.331
1e49:6e.331 1e4a:6e.32d 1e4b:6e.32d 1e4c:6f.303.301 1e4d:6f.303.301 1e4e:6f.303.308 1e4f:6f.303.308
1e50:6f.304.300 1e51:6f.304.300 1e52:6f.304.301 1e53:6f.304.301 1e54:70.301 1e55:70.301 1e56:70.307
1e57:70.307 1e58:72.307 1e59:72.307 1e5a:72.323 1e5b:72.323 1e5c:72.323.304 1e5d:72.323.304
1e5e:72.331 1e5f:72.331 1e60:73.307 1e61:73.307 1e62:73.323 1e63:73.323 1e64:73.301.307
1e65:73.301.307 1e66:73.30c.307 1e67:73.30c.307 1e68:73.323.307 1e69:73.323.307 1e6a:74.307
1e6b:74.307 1e6c:74.323 1e6d:74.323 1e6e:74.331 1e6f:74.331 1e70:74.32d 1e71:74.32d 1e72:75.324
1e73:75.324 1e74:75.330 1e75:75.330 1e76:75.32d 1e77:75.32d 1e78:75.303.301 1e79:75.303.301
1e7a:75.304.308 1e7b:75.304.308 1e7c:76.303 1e7d:76.303 1e7e:76.323 1e7f:76.323 1e80:77.300
1e81:77.300 1e82:77.301 1e83:77.301 1e84:77.308 1e85:77.308 1e86:77.307 1e87:77.307 1e88:77.323
1e89:77.323 1e8a:78.307 1e8b:78.307 1e8c:78.308 1e8d:78.308 1e8e:79.307 1e8f:79.307 1e90:7a.302
1e91:7a.302 1e92:7a.323 1e93:7a.323 1e94:7a.331 1e95:7a.331 1e96:68.331 1e97:74.308 1e98:77.30a
1e99:79.30a 1e9b:17f.307 1e9e:df 1ea0:61.323 1ea1:61.323 1ea2:61.309 1ea3:61.309 1ea4:61.302.301
1ea5:61.302.301 1ea6:61.302.300 1ea7:61.302.300 1ea8:61.302.309 1ea9:61.302.309 1eaa:61.302.303
1eab:61.302.303 1eac:61.323.302 1ead:61.323.302 1eae:61.306.301 1eaf:61.306.301 1eb0:61.306.300
1eb1:61.306.300 1eb2:61.306.309 1eb3:61.306.309 1eb4:61.306.303 1eb5:61.306.303 1eb6:61.323.306
1eb7:61.323.306 1eb8:65.323 1eb9:65.323 1eba:65.309 1ebb:65.309 1ebc:65.303 1ebd:65.303
1ebe:65.302.301 1ebf:65.302.301 1ec0:65.302.300 1ec1:65.302.300 1ec2:65.302.309 1ec3:65.302.309
1ec4:65.302.303 1ec5:65.302.303 1ec6:65.323.302 1ec7:65.323.302 1ec8:69.309 1ec9:69.309 1eca:69.323
1ecb:69.323 1ecc:6f.323 1ecd:6f.323 1ece:6f.309 1ecf:6f.309 1ed0:6f.302.301 1ed1:6f.302.301
1ed2:6f.302.300 1ed3:6f.302.300 1ed4:6f.302.309 1ed5:6f.302.309 1ed6:6f.302.303 1ed7:6f.302.303
1ed8:6f.323.302 1ed9:6f.323.302 1eda:6f.31b.301 1edb:6f.31b.301 1edc:6f.31b.300 1edd:6f.31b.300
1ede:6f.31b.309 1edf:6f.31b.309 1ee0:6f.31b.303 1ee1:6f.31b.303 1ee2:6f.31b.323 1ee3:6f.31b.323
1ee4:75.323 1ee5:75.323 1ee6:75.309 1ee7:75.309 1ee8:75.31b.301 1ee9:75.31b.301 1eea:75.31b.300
1eeb:75.31b.300 1eec:75.31b.309 1eed:75.31b.309 1eee:75.31b.303 1eef:75.31b.303 1ef0:75.31b.323
1ef1:75.31b.323 1ef2:79.300 1ef3:79.300 1ef4:79.323 1ef5:79.323 1ef6:79.309 1ef7:79.309 1ef8:79.303
1ef9:79.303 1efa:1efb 1efc:1efd 1efe:1eff 212a:6b 212b:61.30a 304c:304b.3099 304e:304d.3099
3050:304f.3099 3052:3051.3099 3054:3053.3099 3056:3055.3099 3058:3057.3099 305a:3059.3099
305c:305b.3099 305e:305d.3099 3060:305f.3099 3062:3061.3099 3065:3064.3099 3067:3066.3099
3069:3068.3099 3070:306f.3099 3071:306f.309a 3073:3072.3099 3074:3072.309a 3076:3075.3099
3077:3075.309a 3079:3078.3099 307a:3078.309a 307c:307b.3099 307d:307b.309a 3094:3046.3099
309e:309d.3099 30ac:30ab.3099 30ae:30ad.3099 30b0:30af.3099 30b2:30b1.3099 30b4:30b3.3099
30b6:30b5.3099 30b8:30b7.3099 30ba:30b9.3099 30bc:30bb.3099 30be:30bd.3099 30c0:30bf.3099
30c2:30c1.3099 30c5:30c4.3099 30c7:30c6.3099 30c9:30c8.3099 30d0:30cf.3099 30d1:30cf.309a
30d3:30d2.3099 30d4:30d2.309a 30d6:30d5.3099 30d7:30d5.309a 30d9:30d8.3099 30da:30d8.309a
30dc:30db.3099 30dd:30db.309a 30f4:30a6.3099 30f7:30ef.3099 30f8:30f0.3099 30f9:30f1.3099
30fa:30f2.3099 30fe:30fd.3099`;
}
