# fuzz — ts against go, differentially

The same bytes through `ts/` (in process) and `go/` (a batch driver, built 64-bit and 32-bit ARM),
compared exactly: the §9.1 result as JCS, or the rejection reason; for JSON, the JCS bytes and the
signing input. No new dependencies. Run from the repository root after `cd ts && npx tsc`.

```sh
(cd ts && npm ci)                                   # once: the fuzzer uses the ts package's dependencies
node fuzz/fuzz.mjs --cases 20000 --seed 20261213   # all kinds; ~15 min on a phone
node fuzz/fuzz.mjs --case 1234                      # one case again, both answers printed
node fuzz/fuzz.mjs --case 1234 --dump > c.json      # its bytes (kind, now and mutations on stderr)
node fuzz/one.mjs c.json [now] [--jcs]              # any file through ts, go64, go32
node fuzz/bounds.mjs [--scale 0.1] [--only name]    # time and peak memory on large inputs
```

Options: `--seed N` (default 20261213), `--cases N`, `--from K` (first index; shards a run),
`--kinds mut,resign,gen,jcs`, `--no32`, `--out DIR` (default `$TMPDIR/sigelo-fuzz-<seed>`). A case
is a function of the seed and its index only, so `--case K` reproduces it anywhere. Exit 1 on any
divergence; the first five inputs of each divergence class are written to `--out`
(`case-K.json` + `case-K.out`), and `summary-<from>.json` holds the counts and an outcome histogram.

| Kind | What |
|---|---|
| `mut` | a corpus text (every bundle and parity case in `test-vectors.json`, every signed vector put into the base bundle) through 1–5 tree mutations — key renames to escape-equivalent spellings, duplicate keys, reordering, deletion, numbers at ±2^53 and ±2^63, `-0`, leading zeros, `1E2`, strings with `\u0000`, lone and reversed surrogates, noncharacters, 200 000-character strings, nesting to depth 505–514, items moved to another slot — then sometimes one byte-level mutation (bit flips, invalid UTF-8, BOM, bad whitespace, truncation, trailing garbage) |
| `resign` | a corpus bundle whose attestation, binding or rotation bodies are changed in memory and signed again with the vector seeds, so the odd body carries a valid signature |
| `gen` | a bundle built from scratch with the ts signing code: random chains of voluntary and recovery rotations (forks, ties, cycles, commitments carried or not, stale keys, bad `sig_next`), attestations and bindings at time boundaries, every `typ` in a wrong slot |
| `jcs` | random JSON (keys ordered by UTF-16 vs code point, every escape class, integers at the edges, depth near 512) |

`go-driver/` is the Go side: one JSON request per line on stdin, the answer base64 on stdout, so a
reason that is not UTF-8 survives. `bounds.mjs` runs each large input in a fresh process per side
and reads its peak RSS.
