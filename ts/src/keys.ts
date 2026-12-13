// SPDX-License-Identifier: MIT
/**
 * Root-seed derivation (MONERO.md §2). One 32-byte root `S`, generated offline, is the only
 * backup; everything else is a pure function of it.
 *
 * ```
 * vault    = the Monero wallet whose 25-word seed is S: b = sc_reduce32(S), a = H_s(b)
 * k(path)  = HKDF-SHA256(ikm = S, salt = "", info = path)          -> 32 bytes
 * identity = Ed25519 seed  k("sigelo/v1/identity/ed25519/<n>")     n = rotation counter
 * recovery = Ed25519 seed  k("sigelo/v1/recovery/ed25519")
 * vendor   = Ed25519 seed  k("sigelo/v1/vendor/ed25519/<n>")       n = rotation counter; signs licences only
 * vendor recovery = Ed25519 seed  k("sigelo/v1/vendor/recovery/ed25519")   the vendor's own; never the root's
 * role recovery = Ed25519 seed  k("sigelo/v1/role/<name>/recovery/ed25519")  a named identity's own (a relay operator, a group owner)
 * wallet   = b = sc_reduce32(k("sigelo/v1/monero/<w>"))            a = H_s(b), B = bG, A = aG
 * keeper   = K_j = k("sigelo/v1/keeper/<j>")                        j = keeper index
 * agent    = Ed25519 seed  k(K, "sigelo/v1/identity/<i>/ed25519/<n>")  i = account, on K not S
 * delegate = Ed25519 seed  k(K, "sigelo/v1/delegate/<i>/ed25519/<n>")  i = its account, minted by POST /delegate
 * ```
 *
 * Ed25519 takes its seed raw; only the Monero branch reduces mod l. The path string is the
 * HKDF `info` verbatim — change one byte of it and every key below it changes, so the paths
 * are literals here and must never be "tidied".
 *
 * The human carries `S` as a **Monero 25-word seed** (Electrum-style, in any of Monero's twelve languages): any stock
 * Monero wallet restores the vault from it, and sigelo re-derives everything else from the
 * same words. The vault is the Owner's cold wallet and is never loaded by a keeper; the
 * `treasury` a keeper spends is the derived wallet above (MONERO.md §2). `S` must be a
 * canonical nonzero scalar (0 < S < l): only then is the vault's spend key `S` itself, so the words a wallet
 * shows back are the words sigelo was given.
 */
import * as ed from '@noble/ed25519';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { encodeAddress, keysFromSpend, Net, scReduce32 } from './monero.js';
import { decodeWords as decode, encodeWords as encode, mnemonicLanguage as language, MnemonicError, type MnemonicLanguage } from './mnemonic.js';
import { commitmentOf, encodeKey, Identity, keygen, SigeloError } from './sigelo.js';

export { MNEMONIC_CODES, MNEMONIC_LANGUAGES, type MnemonicLanguage } from './mnemonic.js';

/**
 * A fresh root, as its 25 words. Generate it on the air-gapped box and nowhere else (MONERO.md
 * §2), in list `lang` (default English). Uniform over [1, l), as Monero's own random32_unbiased (src/crypto/crypto.cpp:168-182):
 * 253 random bits, redrawn while >= l or zero (about half the draws), so the vault's spend key
 * is S itself.
 */
export function newRoot(lang = 'en'): string {
  const S = newRootBytes();
  try { return encodeMoneroWords(S, lang); } finally { S.fill(0); }
}

/**
 * The same fresh root as bytes, for a caller that holds `S` and zeroes it itself (the phone apps'
 * create, apps/contact/create.mjs): no words string is made until one is shown. Rejected draws are zeroed.
 */
export function newRootBytes(): Uint8Array {
  for (;;) {
    const r = randomBytes(32);
    r[31] = r[31]! & 0x1f;
    if (canonical(r)) return r;
    r.fill(0);
  }
}

/** `k(path) = HKDF-SHA256(ikm = S, salt = "", info = path)`, 32 bytes. */
export function k(S: Uint8Array, path: string): Uint8Array {
  if (S.length !== 32) throw new SigeloError(`root: seed must be 32 bytes, got ${S.length}`);
  return hkdf(sha256, S, new Uint8Array(0), utf8ToBytes(path), 32);
}

/** Ed25519 seed for identity rotation `n`. Raw seed: the Ed25519 branch never reduces. */
export function identitySeed(S: Uint8Array, n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new SigeloError(`identity: rotation counter must be a non-negative integer, got ${n}`);
  return k(S, `sigelo/v1/identity/ed25519/${n}`);
}

/**
 * Ed25519 seed for the vendor identity (the key that signs licences), rotation `n`. Its own label,
 * never `identity`: the vendor key and the operator's root identity are different keys of one root.
 * Its genesis commits to the vendor's OWN recovery key (`vendorRecoverySeed`), never the root's: the
 * vendor genesis is published, and a shared commitment would link the operator's fleet to it. The
 * 25 words still restore the key, the DID and the recovery (src/ceremony.ts `vendorChain`).
 */
export const vendorSeed = (S: Uint8Array, n: number): Uint8Array => k(S, `sigelo/v1/vendor/ed25519/${index('vendor rotation', n)}`);

/**
 * Keeper root `K_j`: the subtree of `S` one keeper holds so it can mint agent identities
 * after the ceremony has forgotten `S` (MONERO.md §2). A root in its own right: `identitySeed`,
 * `walletFromRoot` and `agentIdentitySeed` all take it where they take `S`.
 */
export const keeperRoot = (S: Uint8Array, j: number): Uint8Array => k(S, `sigelo/v1/keeper/${index('keeper', j)}`);

/**
 * Ed25519 seed for agent `i` (its account index), rotation `n`, under keeper root `K`. The
 * account segment sits before `ed25519`, so no agent path equals a keeper's own
 * `identity/ed25519/<n>`; decimal without leading zeros keeps every path a distinct string.
 */
export const agentIdentitySeed = (K: Uint8Array, i: number, n: number): Uint8Array =>
  k(K, `sigelo/v1/identity/${index('agent', i)}/ed25519/${index('agent rotation', n)}`);

/**
 * Ed25519 seed for the delegate a keeper's `POST /delegate` mints at account `i`, rotation `n`,
 * under keeper root `K`. Its own label, not `agentIdentitySeed`'s: an enrolled worker `i` under
 * the same `K` (`sigelo-agent enrol`, apps/contact/enrol.mjs) holds `agentIdentitySeed(K, i, n)`, and
 * a delegating agent that receives its delegate's seed must not receive a worker's key. Spend
 * log lines carry `"kdf": "delegate/1"` for this; a line without it was minted before, with
 * `agentIdentitySeed` (apps/keeper/tree.ts `delegateSeed`).
 */
export const delegateIdentitySeed = (K: Uint8Array, i: number, n: number): Uint8Array =>
  k(K, `sigelo/v1/delegate/${index('delegate', i)}/ed25519/${index('delegate rotation', n)}`);

/** A path index: a safe non-negative integer, so `${v}` is plain decimal with no exponent. */
function index(what: string, v: number): number {
  if (!Number.isSafeInteger(v) || v < 0) throw new SigeloError(`${what}: index must be a non-negative integer, got ${v}`);
  return v;
}

/** Ed25519 seed for the recovery key. One per root: recovery outlives every rotation. */
export const recoverySeed = (S: Uint8Array): Uint8Array => k(S, 'sigelo/v1/recovery/ed25519');

/**
 * Ed25519 seed for the vendor's recovery key: one for every vendor rotation `n`, as `recoverySeed`
 * is for the root identity's. Its own label, so the vendor's published genesis and rotations carry
 * nothing computable from, or equal to, the root recovery key or any other identity's commitment.
 */
export const vendorRecoverySeed = (S: Uint8Array): Uint8Array => k(S, 'sigelo/v1/vendor/recovery/ed25519');

/**
 * A role's name (`roleRecoverySeed`): 2 to 32 of a-z, 0-9 and -, starting with a letter; never `vendor`,
 * which has its own paths. Lower case only, so one role has one path.
 */
export const ROLE_NAME = /^[a-z][a-z0-9-]{1,31}$/;
const roleName = (name: string): string => {
  if (typeof name !== 'string' || !ROLE_NAME.test(name) || name === 'vendor') throw new SigeloError(`role: ${JSON.stringify(name)} is not a role name (2 to 32 of a-z, 0-9 and -, a letter first; not vendor)`);
  return name;
};

/**
 * Ed25519 seed for the recovery key of a named identity of the same root (a relay operator, a group's owner):
 * its key is made where it is used (`sigelo-agent init --recovery <the public half>`), its recovery comes
 * from the 25 words alone. Its own label per name, so no two such identities, nor the root's or the
 * vendor's, share a commitment: nothing published links them (as vendorRecoverySeed).
 */
export const roleRecoverySeed = (S: Uint8Array, name: string): Uint8Array => k(S, `sigelo/v1/role/${roleName(name)}/recovery/ed25519`);

/** The role's recovery public key, multibase: what `sigelo-agent init --recovery` takes. */
export const roleRecoveryPublicKey = (S: Uint8Array, name: string): string => encodeKey(ed.getPublicKey(roleRecoverySeed(S, name)));

/** `sha256:<hex>` of the vendor recovery public key: what the vendor genesis carries. */
export const vendorRecoveryCommitment = (S: Uint8Array): string => commitmentOf(encodeKey(ed.getPublicKey(vendorRecoverySeed(S))));

/** The recovery **public** key, multibase. The only half that ever leaves the offline box. */
export const recoveryPublicKey = (S: Uint8Array): string => encodeKey(ed.getPublicKey(recoverySeed(S)));

/** `sha256:<hex>` of the recovery public key — what a genesis actually carries (SPEC §4). */
export const recoveryCommitment = (S: Uint8Array): string => commitmentOf(recoveryPublicKey(S));

/** What the agent and the operator may hold: sees every receipt, can spend nothing. */
export interface ViewOnlyWallet { a: Uint8Array; B: Uint8Array; address: string }
export interface Wallet extends ViewOnlyWallet {
  b: Uint8Array; A: Uint8Array;
  /** Drop the spend key. The result is what MONERO.md §2's table hands to a runtime. */
  viewOnly(): ViewOnlyWallet;
}

/**
 * One Monero wallet from the root. `name` is the §2 wallet name — `treasury`, `allowance`,
 * `counterparty/<id>` — and goes into the path verbatim, so it is part of the backup.
 * `net` is explicit on purpose: an address is the one field a human will copy wrong.
 */
export function walletFromRoot(S: Uint8Array, name: string, net: Net): Wallet {
  if (name === '') throw new SigeloError('wallet: name must not be empty');
  return walletOf(k(S, `sigelo/v1/monero/${name}`), net);
}

/**
 * The vault: the wallet a stock Monero wallet restores from `S`'s 25 words (`b = sc_reduce32(S)`,
 * `a = sc_reduce32(Keccak(b))`: account_base::generate, src/cryptonote_basic/account.cpp:179-187,
 * and generate_keys, src/crypto/crypto.cpp:198-212). The Owner's, cold:
 * no keeper ever loads it, because its spend key is `S` and `S` is every identity (MONERO.md §2).
 * HKDF-extract over `S` yields a PRK unrelated to `sc_reduce32(S)`, so no derived key is `b` or `a`.
 */
export const vaultFromRoot = (S: Uint8Array, net: Net): Wallet => walletOf(S, net);

function walletOf(seed: Uint8Array, net: Net): Wallet {
  const { b, a, B, A } = keysFromSpend(seed); // keysFromSpend reduces: b = sc_reduce32(seed)
  const address = encodeAddress({ net, kind: 'standard', spend: B, view: A });
  return { b, a, B, A, address, viewOnly: () => ({ a, B, address }) };
}

/**
 * A full sigelo identity for rotation `n`, its recovery commitment taken from the same root
 * unless a foreign `recoveryPub` is passed. `created`/`nonce` exist so the offline box can
 * reproduce a genesis byte-for-byte; without them keygen randomises the nonce, so the DID of
 * two calls differs even though the key does not.
 */
export function deriveIdentity(
  S: Uint8Array, n: number, recoveryPub?: Uint8Array | string | null,
  opts: { created?: string; nonce?: Uint8Array | string } = {},
): Identity {
  return keygen({ seed: identitySeed(S, n), recovery: recoveryPub === undefined ? recoveryPublicKey(S) : recoveryPub, ...opts });
}

// ---------------------------------------------------------------- Monero 25 words for S

/*
 * Monero's Electrum-style mnemonic, per src/mnemonics/electrum-words.cpp (monero d02c7c57; unchanged
 * at 46d789f). Each 4-byte little-endian chunk x becomes three indices into the 1626-word list
 * (bytes_to_words, :471-473):  w1 = x % n,  w2 = (x/n + w1) % n,  w3 = (x/n/n + w2) % n.
 * The 25th word repeats word crc32(the list's own prefixes of the 24, concatenated, as UTF-8 bytes) % 24
 * (create_checksum_index, :192-209, appended at :488; boost::crc_32_type is the IEEE CRC-32). Decoding inverts it
 * (words_to_bytes, :323-324): x = w1 + n((n - w1 + w2) % n) + n²((n - w2 + w3) % n), which
 * Monero computes in uint32 and then refuses unless x % n == w1 (:326). For x < 2^32 that always
 * holds; past 2^32 it never does (2^32 % 1626 = 490), so the check is exactly "x < 2^32" and
 * that is how it is written. Words match whole or as exactly the list's prefix (3 letters in English),
 * in any of Monero's twelve languages; English is the default for output. src/mnemonic.ts has the
 * twelve lists, the matching rules and the refusal of words two languages both decode.
 */

/** More than one of Monero's lists decodes the words with a valid checksum: ask the person which (`candidates`, codes; the CLI: --lang). */
export class MnemonicAmbiguous extends SigeloError {
  readonly code = 'mnemonic_ambiguous';
  constructor(message: string, readonly candidates: readonly string[]) { super(message); }
}
/** src/mnemonic.ts's refusals as sigelo's: a SigeloError, or a MnemonicAmbiguous naming the candidates. */
function sig<T>(f: () => T): T {
  try { return f(); } catch (e) {
    if (!(e instanceof MnemonicError)) throw e;
    throw e.candidates ? new MnemonicAmbiguous(e.message, e.candidates) : new SigeloError(e.message);
  }
}
/** The list for a --lang code (de es pt fr it nl ru ja zh eo jbo en); anything else is a rejection naming them. */
export const mnemonicLanguage = (code: string): MnemonicLanguage => sig(() => language(code));
const encodeWords = (b: Uint8Array, lang: string): string => sig(() => encode(b, lang));
const decodeWords = (text: string, lang?: string): { seed: Uint8Array; lang: string } => sig(() => decode(text, lang));

/** 32 bytes -> Monero's 25 words, exactly as bytes_to_words, in list `lang` (default English). No canonicality check: see `mnemonicFromRoot`. */
export const encodeMoneroWords = (b: Uint8Array, lang = 'en'): string => encodeWords(b, lang);

/**
 * Monero's 25 words -> 32 bytes, checksum enforced: a mistyped or reordered word is a rejection, never a key.
 * Any of the twelve languages; `lang` restricts it to one. Words two languages decode are a `MnemonicAmbiguous`.
 */
export const decodeMoneroWords = (text: string, lang?: string): Uint8Array => decodeWords(text, lang).seed;

/**
 * 0 < S < l. At or past l, a wallet restored from the words re-exports the words of
 * sc_reduce32(S) — which sigelo reads as another root; zero is a spend key Monero never makes.
 */
const canonical = (S: Uint8Array): boolean => bytesToHex(scReduce32(S)) === bytesToHex(S) && S.some((x) => x !== 0);
function checkCanonical(S: Uint8Array, what: string): Uint8Array {
  if (!canonical(S)) {
    throw new SigeloError(`${what}: not a canonical root (need 0 < S < l) — a Monero wallet restored from it would show different words, and sigelo would derive a different root from those`);
  }
  return S;
}

/** The 25 words of a root, in list `lang` (default English). Refuses a non-canonical `S` (see `checkCanonical`). */
export const mnemonicFromRoot = (S: Uint8Array, lang = 'en'): string => encodeMoneroWords(checkCanonical(S, 'mnemonic'), lang);

/** The root `S` from its 25 words and the language they were in: checksum enforced, canonical scalar required. */
export function rootAndLanguageFromMnemonic(words: string, lang?: string): { root: Uint8Array; lang: string } {
  const d = decodeWords(words, lang);
  try { return { root: checkCanonical(d.seed, 'mnemonic'), lang: d.lang }; } catch (e) { d.seed.fill(0); throw e; }
}

/** The root `S` from its 25 words (any language, or `lang` only): checksum enforced, canonical scalar required. */
export const rootFromMnemonic = (words: string, lang?: string): Uint8Array => rootAndLanguageFromMnemonic(words, lang).root;

/** Accept a root as its 25 words (any language, or `lang` only) or as 64 hex characters. Anything else is a rejection. */
export function parseRoot(text: string, lang?: string): Uint8Array {
  const s = text.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) return checkCanonical(Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16))), 'root');
  return rootFromMnemonic(s, lang);
}

/**
 * Everything §2 derives on `S`, in one call: what src/offline.ts splits between the holders.
 * `keepers` is how many keeper roots to emit, `K_0 … K_{keepers-1}`; the other fields do not
 * depend on it. Any 32 bytes are accepted here (the vault is then `sc_reduce32(S)`'s wallet);
 * canonicality is enforced where a human's root comes in: `newRoot`, `parseRoot`, the ceremony.
 */
export function deriveRoot(S: Uint8Array, net: Net, n = 0, keepers = 1): {
  identity: Uint8Array; recovery: { seed: Uint8Array; key: string; commitment: string };
  vault: Wallet; treasury: Wallet; allowance: Wallet; keepers: Uint8Array[];
} {
  const seed = recoverySeed(S);
  return {
    identity: identitySeed(S, n),
    recovery: { seed, key: encodeKey(ed.getPublicKey(seed)), commitment: commitmentOf(encodeKey(ed.getPublicKey(seed))) },
    vault: vaultFromRoot(S, net),
    treasury: walletFromRoot(S, 'treasury', net),
    allowance: walletFromRoot(S, 'allowance', net),
    keepers: Array.from({ length: index('keepers', keepers) }, (_, j) => keeperRoot(S, j)),
  };
}
