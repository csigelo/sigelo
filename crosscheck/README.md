# crosscheck — sigelo against third-party code

`ts/` and `go/` checked against answers from code and vectors sigelo's authors did not write.
Nothing in `ts/` or `go/` is modified; the Go driver reaches three unexported primitives through
`go build -overlay`.

```sh
crosscheck/run.sh              # full run, ~2 min
crosscheck/run.sh --quick      # 10 % of the random cases
crosscheck/run.sh --self-test  # damages every 7th sigelo answer; passes iff every section notices
```

`CROSSCHECK_ONLY=<section>` runs one section (e.g. `xwing`). Exit 0 iff no unexplained divergence.
Fetches and builds go to `.work/` (git-ignored, reused); network only fills it (pinned checkouts, a
pinned PyPI venv, `rfc8032.txt` checked by SHA-256). Random seed: `CROSSCHECK_SEED` (default
20260929). Output: `results/latest/{summary,divergences,explained,oracle-splits}.json`; `results/`
holds the recorded run the tables cite (update: copy after a full run, with the README).

## Oracles

| Oracle | Version | Used for |
|---|---|---|
| cyberphone/json-canonicalization (RFC 8785 author's reference): testdata, Python `Canonicalize.py` + `NumberToJson.py`, Go `jsoncanonicalizer`, Node `node-es6/canonicalize.js` | commit `19d51d7` | JCS: the six testdata pairs; three independent canonicalizers and ES6 number formatters on random input |
| monero-python (PyPI `monero`) | 1.1.1 | Monero base58, address parsing, integrated addresses, subaddresses (`Wallet.get_address`), wallet keys from a seed, 25-word `Seed` |
| libsodium via PyNaCl | PyNaCl 1.6.2 | Ed25519 signing/verification end to end; also monero-python's point arithmetic |
| RFC 8032 text (rfc-editor.org) | SHA-256 `ed63657f…` | §7.1 vectors (parsed); §6 Python code (exec'd) as the canonical-point decoder tie-breaking address disagreements |
| C2SP/wycheproof `ed25519_test.json` | commit `3fa63dd` | 151 Ed25519 verification vectors |
| novifinancial/ed25519-speccheck `cases.json` | commit `6551933` | 12 edge cases (small order, non-canonical A/R, S ≥ L, cofactored vs cofactorless) |
| `base58` (PyPI) | 2.1.1 | sigelo's base58btc multibase (keys, signatures) |
| Go `crypto/hpke` (`MLKEM768X25519`, X-Wing), `crypto/mlkem` (+ `mlkemtest` derandomized encapsulation) | Go on PATH (1.27.1 recorded) | `@noble/post-quantum` 0.7.1's X-Wing and ML-KEM-768 (sigelo-contact's KEM, `driver-kem.mjs`); X-Wing secrets compared via HPKE Export (Go has no raw X-Wing decapsulation) |
| draft-ietf-hpke-pq vectors, Go's `src/crypto/hpke/testdata/hpke-pq.json` | SHA-256 `963d5c31…` (Go 1.27.1) | 2 X-Wing, 1 ML-KEM-768 known answers; `driver-kem.mjs`'s RFC 9180 exporter vs `exporter_secret` |
| node:crypto ML-KEM-768 (OpenSSL) | Node on PATH (24.18.1 recorded) | ML-KEM-768: public key from a seed, decapsulation, implicit rejection, OpenSSL-random encapsulation |

SigV2 is not covered (monero-python has no message signatures); `ts/`'s `wallet_rpc_oracle` checks
it against `monero-wallet-rpc`.

## Recorded run (`results/summary.json`): 0 divergences

| Target | Cases | ts | go | Notes |
|---|---|---|---|---|
| JCS testdata pairs (+2 float-free variants) | 8 | 6 byte-equal, 2 rejected | same | rejected: `structures.json` (`56.0`), `values.json` (floats), as SPEC §3 forbids non-integers; their float-free variants are byte-equal |
| JCS random documents (escapes, whitespace, astral keys, U+2028, C0/C1, ints) | 20 000 | 20 000 = | 20 000 = | Python, Go and Node references all agree; Go's takes only an object/array at top level, so Python+Node decide the 1 252 top-level scalars |
| JCS integers ±2^53−1 vs ES6 Number::toString | 100 008 | all = | all = | three reference formatters agree |
| JCS integers just outside the range (2^53, 10^16−1, 10^21 …) | 6 | 6 rejected | 6 rejected | ES6 re-spells 10^16−1 as `10000000000000000`; sigelo refuses rather than re-spell |
| JCS random doubles spelled by the ES6 reference | 100 000 | 12 243 accepted byte-for-byte, 87 757 rejected | same | every accepted spelling is a plain integer ≤ 2^53−1; nothing re-spelled |
| JCS SPEC §3/§3.1 restrictions RFC 8785 would accept (float, noncharacter, lone surrogate, duplicate key, `__proto__`, depth 513) | 6 × 300 | all rejected | all rejected | ts and go always reject at the same stage (parse vs canonicalize) |
| Monero base58 encode | 10 000 | = | = | |
| Monero base58 decode (valid + fuzzed: bad digits, block lengths, overflow blocks) | 20 000 | 19 935 agree, 65 explained | same | explained = oracle bug B1 |
| Wallet keys + address from a 32-byte seed (b, a, address) | 5 000 | = | = | mainnet / stagenet / testnet |
| Subaddress derivation (random major/minor, up to 2^32−1) | 2 500 | = | = | |
| Parse valid addresses (standard / integrated / subaddress) | 10 000 | = | = | net, kind, keys, payment id |
| Parse adversarial addresses (valid checksum over bad bodies, broken checksums, unknown prefixes, wrong lengths, special points) | 10 000 | 8 066 agree, 1 934 explained | same | explained = O1; every address sigelo accepts has both keys decodable by the RFC 8032 decoder |
| 25-word seed, key → words (3 000 canonical scalars, 1 000 arbitrary, 4 edges) | 4 004 | = | = | `go/keys.go` has the codec too |
| 25-word seed, words → key (round trips, random 24 words + oracle checksum, wrong checksum) | 8 004 | 7 978 agree, 26 explained | same | explained = oracle bug B2 |
| Ed25519 RFC 8032 §7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | 5 | verify + public key = | same | |
| Ed25519 Wycheproof | 151 (88 valid, 63 invalid) | 151 | 151 | incl. S+nL, non-canonical R/A, small-order, truncated, garbage |
| Ed25519 speccheck 0–11 | 12 | `XXVVVVXXXXXX` | `XXVVVVXXXXXX` | = sigelo's documented rule (canonical A and R, A not small order, S < L, cofactored equation); libsodium publishes `XXXVXXXXXXXX`, Go crypto/ed25519 `VVVVXXXXXXXV` |
| End to end: libsodium signs `"sigelo\n" ‖ JCS_ref(body)` | 500 | signing input, public key, `sign()` output, `verifySig` all = | signing input, public key, `VerifySig` all = | |
| … malleated (S+L, flipped R bit, other body, identity key with R=identity, S=0) | 800 | 800 rejected | 800 rejected | libsodium: the same 800 |
| base58btc multibase encode / decode | 10 000 / 10 000 + 2 000 keys | = | = | |
| X-Wing, ML-KEM-768: hpke-pq.json | 2 X-Wing + 1 ML-KEM-768, + 1 RFC 9180 exporter secret | pk, encapsulation, decapsulation all = | Go = | "ts" = noble; "go" = Go's standard library (oracle) |
| X-Wing, random seeds: pk; noble encapsulates, Go decapsulates (also tampered); Go encapsulates, noble decapsulates | 300 each | = | = | |
| ML-KEM-768, random seeds: pk, derandomized encapsulation, decapsulation, implicit rejection, OpenSSL encapsulates and noble decapsulates | 300 each | = | Go =, node:crypto = | |
| `apps/contact/fixtures/kem-vectors.json` (6 X-Wing, 5 ML-KEM-768) | 30 checks | = | Go = | apps tree only |

The speccheck row's rule is the one expectation that is sigelo's own; everything else is an
oracle's answer.

## Explained disagreements (sigelo right, per Monero's C++)

- **B1 — monero-python base58 accepts a full block worth exactly 2^64.** Its `decode_block`
  checks `product > 2**64`; Monero's `decode_block` fails on any carry out of 64 bits (`mul128`
  high word or `tmp < res_num`). `jpXCZedGfVR` decodes to `0000000000000000` in monero-python;
  Monero, sigelo ts and go refuse it ("block overflows its byte length").
- **B2 — monero-python decodes an invalid 25-word phrase to a wrong key, silently.** A word triple
  worth x ≥ 2^32 is formatted as 9 hex digits and `endian_swap` keeps 8. Monero's
  `words_to_bytes` refuses the phrase (`electrum-words.cpp:326`: with uint32 arithmetic,
  `(x mod 2^32) mod 1626 ≠ w1` exactly when x ≥ 2^32, since 1626 = 2·3·271 does not divide
  2^32); sigelo refuses it, the message citing that line.
- **O1 — monero-python does not decode address keys.** It checks length, checksum and netbyte
  only. Monero's `get_account_address_from_str` runs `check_key` on the spend and view keys;
  so does sigelo, refusing addresses whose keys are not canonical curve points. Each such key was
  confirmed undecodable by the RFC 8032 §6 reference decoder. Small-order and identity points
  are *accepted* by both sides, as by Monero's `check_key`.
