#!/bin/sh
# SPDX-License-Identifier: MIT
# release/pack-test.sh — the release artifacts, installed and run where no clone is.
#
#   release/pack-test.sh [dist]      dist: a release/build.sh output; default: build one now
#                                    (from HEAD) into a temporary directory
#
# In an empty temporary directory, outside the repository, with HOME pointed there too:
#   1. `npm install` the eight tarballs together (sigelo-transfer from 0.1.21). The pinned `sigelo@^<v>` that the others ask for
#      is met by the sigelo tarball installed beside them, and sigelo-agent's `sigelo-contact@^<v>`
#      by that tarball, so nothing comes from the registry but the third-party dependencies
#      (@noble/*, mqtt).
#   2. The acceptance commands of T4, as a user types them: `npx sigelo-agent init`, the contact
#      verbs (sigelo-contact loaded from sigelo-agent's install; without it, one line says to
#      reinstall sigelo-agent, and one above the install is never run),
#      `npx -p sigelo-spend sigelo-wallet balance`, the keeper installer (`sigelo-spend init`
#      --no-systemd, then `doctor` and `licence show`), the MCP server over stdio (with the
#      contact tools, and without them once sigelo-contact is gone),
#      `sigelo-offline`, `import … from 'sigelo'`, and sigelo-key-agent: started on a temporary
#      socket, an identity made in it (SIGELO_KEY_PROVIDER=agent) signs, then it is stopped.
#   3. Go: `go build ./cmd/sigelo-verify` from the source archive, `--conformance` with it and
#      with the prebuilt binary for this host, and `sha256sum -c SHA256SUMS`.
# One script in both repositories, over what dist holds: in csigelo/sigelo's (sigelo-<v>.tgz and Go,
# no app tarball) 1 installs sigelo alone and 2 is 2d alone, on a bundle the library makes; in the
# apps repository's (no sigelo tarball, no Go) sigelo comes from the registry beside the seven, at the version they
# pin (which may be older than theirs: the apps can release alone), and 3 is skipped.
# Every check prints `ok …`; the first failure prints `FAIL …` and exits 1. The last line is
# `ALL PASS (<n> checks)`. Needs node ≥ 22.18, npm, go, and the registry for @noble/* (retried).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/sigelo-pack-test.XXXXXX")
# the Go module cache under the temporary HOME is read-only by design
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
n=0
ok() { n=$((n + 1)); echo "ok   $*"; }
fail() { echo "FAIL $*" >&2; exit 1; }
retry() { i=1; until "$@"; do [ $i -ge 3 ] && return 1; i=$((i + 1)); echo "pack-test: retry $i: $*" >&2; sleep 5; done; }

if [ $# -ge 1 ]; then
	dist=$(cd "$1" && pwd)
else
	dist=$work/dist
	"$root/release/build.sh" "$dist" > "$work/build.log" 2>&1 || { cat "$work/build.log" >&2; fail "release/build.sh"; }
	ok "release/build.sh → $(ls "$dist" | wc -l | tr -d ' ') files"
fi
lead=ts; [ -f "$root/ts/package.json" ] || lead=apps/agent
v=$(node -p 'require(process.argv[1]).version' "$root/$lead/package.json")
apps=0; [ -f "$dist/sigelo-agent-$v.tgz" ] && apps=1
lib=0; [ -f "$dist/sigelo-$v.tgz" ] && lib=1
tgzs=
for t in sigelo sigelo-contact sigelo-spend sigelo-agent sigelo-mcp sigelo-recovery-kit sigelo-key-agent sigelo-transfer; do
	[ -f "$dist/$t-$v.tgz" ] && tgzs="$tgzs $t"
done
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) os=windows ;; esac
case $(uname -m) in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch=$(uname -m) ;; esac

# 0. The artifacts are the ones SHA256SUMS names.
(cd "$dist" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi) > "$work/sums.log" 2>&1 \
	|| { cat "$work/sums.log" >&2; fail "sha256sum -c SHA256SUMS"; }
ok "SHA256SUMS: $(wc -l < "$dist/SHA256SUMS" | tr -d ' ') files verified"
for t in $tgzs; do
	m=$(tar -xzOf "$dist/$t-$v.tgz" package/package.json)
	printf '%s' "$m" | grep -q '"file:' && fail "$t-$v.tgz: file: dependency in the packed manifest"
	printf '%s' "$m" | grep -q '"private": *true' && fail "$t-$v.tgz: private"
	tar -tzf "$dist/$t-$v.tgz" | grep -qx 'package/LICENSE' || fail "$t-$v.tgz: no LICENSE"
done
if [ $apps = 1 ]; then
dep=$(tar -xzOf "$dist/sigelo-agent-$v.tgz" package/package.json | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>console.log(JSON.parse(s).dependencies["sigelo-contact"]))')
[ "$dep" = "^$v" ] || fail "sigelo-agent-$v.tgz depends on sigelo-contact $dep, not ^$v"
# sigelo-transfer: its two modules and README, never its tests; werift exactly the version dtls-verify.mjs is written for.
listing=$(tar -tzf "$dist/sigelo-transfer-$v.tgz")
for f in rtc.mjs dtls-verify.mjs README.md LICENSE package.json; do printf '%s\n' "$listing" | grep -qx "package/$f" || fail "sigelo-transfer-$v.tgz has no $f"; done
printf '%s\n' "$listing" | grep -q 'test-' && fail "sigelo-transfer-$v.tgz carries the tests"
w=$(tar -xzOf "$dist/sigelo-transfer-$v.tgz" package/package.json | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>console.log(JSON.parse(s).dependencies.werift))')
wv=$(tar -xzOf "$dist/sigelo-transfer-$v.tgz" package/dtls-verify.mjs | sed -n "s/^export const WERIFT = '\([0-9.]*\)';/\1/p")
[ -n "$wv" ] && [ "$w" = "$wv" ] || fail "sigelo-transfer-$v.tgz: werift \"$w\", dtls-verify.mjs is written for \"$wv\""
ok "packed manifests: no file: dependency, none private, LICENSE in each; sigelo-agent depends on sigelo-contact ^$v; sigelo-transfer: rtc.mjs, dtls-verify.mjs, no tests, werift $w exactly"
else
ok "packed manifest: no file: dependency, not private, LICENSE in it ($tgzs)"
fi

# 1. A consumer with nothing but the tarballs.
c=$work/consumer
case $c in "$root"/*) fail "the consumer directory $c is inside the repository" ;; esac
mkdir -p "$c" "$work/home"
export HOME=$work/home npm_config_cache=$work/npm-cache npm_config_update_notifier=false
unset SIGELO_IDENTITY SIGELO_WALLET_URL SIGELO_WALLET_TOKEN SIGELO_WALLET_CONFIG 2>/dev/null || true
# The XDG base directories win over HOME (sigelo-agent keeps its identity in
# $XDG_CONFIG_HOME/moadim, sigelo-spend its registry in $XDG_CONFIG_HOME/sigelo-spend), so a
# caller's would send them outside the temporary HOME: into the builder's own config, and on a
# GitHub runner, which exports XDG_CONFIG_HOME, 2a failed "no identity at $HOME/.config".
# XDG_RUNTIME_DIR goes too: nothing here may reach the caller's systemd --user.
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR 2>/dev/null || true
cd "$c"
printf '{ "name": "consumer", "private": true, "type": "module" }\n' > package.json
# the tarballs; in the apps repository's dist, sigelo itself from the registry, at exactly the version
# the apps pin (sigelo-agent's `sigelo: ^<sv>`): the protocol keeps its own version when the apps release alone
sv=$v
if [ $lib = 0 ]; then
	sv=$(tar -xzOf "$dist/sigelo-agent-$v.tgz" package/package.json | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{const d=JSON.parse(s).dependencies.sigelo??"";console.log(/^\^\d+\.\d+\.\d+$/.test(d)?d.slice(1):"")})')
	[ -n "$sv" ] || fail "sigelo-agent-$v.tgz: its sigelo dependency is not ^X.Y.Z"
fi
set --; for t in $tgzs; do set -- "$@" "$dist/$t-$v.tgz"; done
[ $lib = 1 ] || set -- "sigelo@$sv" "$@"
retry npm install --no-audit --no-fund --silent "$@" \
	> "$work/install.log" 2>&1 || { cat "$work/install.log" >&2; fail "npm install of the tarballs"; }
for p in sigelo $tgzs; do
	[ -L "node_modules/$p" ] && fail "node_modules/$p is a link, not an install"
	[ -f "node_modules/$p/package.json" ] || fail "node_modules/$p missing"
done
# one sigelo and one sigelo-contact, the tarballs', shared by their dependents (no nested copy from a registry)
[ -z "$(find node_modules -mindepth 3 -path '*/node_modules/sigelo/package.json')" ] || fail "a nested second copy of sigelo"
[ -z "$(find node_modules -mindepth 3 -path '*/node_modules/sigelo-contact/package.json')" ] || fail "a nested second copy of sigelo-contact"
[ -z "$(find node_modules -mindepth 3 -path '*/node_modules/sigelo-agent/package.json')" ] || fail "a nested second copy of sigelo-agent"
ok "npm install of the tarballs ($tgzs) in $c (one shared sigelo $sv, one sigelo-contact, one sigelo-agent)"
if [ $apps = 1 ]; then
# sigelo-contact finds sigelo-transfer beside it, with its DTLS checks in place (TURN_OK; else it would not load).
out=$(node --input-type=module -e "const { pathToFileURL } = await import('node:url'); const m = await import(pathToFileURL(process.argv[1]).href); const r = await m.loadRtc(); console.log(r ? 'TURN_OK ' + r.TURN_OK : 'none')" "$c/node_modules/sigelo-contact/transfer-node.mjs" 2>&1)
[ "$out" = 'TURN_OK true' ] || fail "sigelo-contact's loadRtc() beside sigelo-transfer: $out"
ok "sigelo-contact loads sigelo-transfer from the install: its DTLS checks in place (TURN_OK true)"

# 2a. sigelo-agent
out=$(npx sigelo-agent init 2>&1) && fail "init without a recovery choice succeeded"
printf '%s' "$out" | grep -q -- '--no-recovery' || fail "npx sigelo-agent init: unclear refusal: $out"
ok "npx sigelo-agent init: refuses without a recovery choice, names --no-recovery"
out=$(npx sigelo-agent init --no-recovery 2>/dev/null) || fail "npx sigelo-agent init --no-recovery"
d=$(printf '%s' "$out" | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>console.log(JSON.parse(s).did))')
case $d in did:sigelo:*) ;; *) fail "init printed no did: $out" ;; esac
[ -f "$HOME/.config/moadim/sigelo.local.json" ] || fail "no identity at \$HOME/.config/moadim/sigelo.local.json"
npx sigelo-agent whoami 2>/dev/null | grep -q "$d" || fail "npx sigelo-agent whoami"
ok "npx sigelo-agent init --no-recovery → $d; whoami agrees"
npx sigelo-agent bundle > "$work/bundle.json" 2>/dev/null || fail "npx sigelo-agent bundle"
ok "npx sigelo-agent bundle"

# 2a'. the contact verbs from the install: sigelo-agent loads sigelo-contact, its dependency, from it.
#      Nothing here connects: contacts reads the local store, accept refuses the code before it does.
set +e; out=$(npx sigelo-agent invite --help 2>&1); rc=$?; set -e
[ $rc -eq 0 ] && printf '%s' "$out" | grep -q 'invite \[--name <n>\]' || fail "npx sigelo-agent invite --help (exit $rc): $out"
ok "npx sigelo-agent invite --help: the contact verbs' usage, exit 0 (printed before sigelo-contact loads; cli.ts: --help after a verb)"
out=$(npx sigelo-agent contacts 2>&1) || fail "npx sigelo-agent contacts: $out"
printf '%s' "$out" | grep -q '"contacts": \[\]' || fail "npx sigelo-agent contacts: $out"
set +e; out=$(npx sigelo-agent accept sgl1x 2>&1); rc=$?; set -e
[ $rc -eq 1 ] && printf '%s' "$out" | grep -q 'code_length' || fail "npx sigelo-agent accept sgl1x (exit $rc): $out"
ok "npx sigelo-agent contacts → no contacts yet; accept sgl1x → code_length (the installed sigelo-contact ran)"
# The same as `npm i -g sigelo-agent`: a global install into a prefix of its own, its dependencies
# met by the sigelo-contact tarball installed with it, and sigelo's (in the apps repository's dist, none:
# sigelo@^<sv> from the registry).
gl=; [ $lib = 0 ] || gl="$dist/sigelo-$v.tgz"
retry npm install -g --prefix "$work/prefix" --no-audit --no-fund --silent $gl "$dist/sigelo-contact-$v.tgz" "$dist/sigelo-agent-$v.tgz" "$dist/sigelo-transfer-$v.tgz" \
	> "$work/global.log" 2>&1 || { cat "$work/global.log" >&2; fail "npm install -g --prefix of sigelo-agent"; }
g=$work/prefix/bin/sigelo-agent; [ -e "$g" ] || g=$work/prefix/sigelo-agent.cmd   # Windows puts the shims in the prefix
set +e; out=$("$g" invite --help 2>&1); rc=$?; set -e
[ $rc -eq 0 ] && printf '%s' "$out" | grep -q 'invite \[--name <n>\]' || fail "global sigelo-agent invite --help (exit $rc): $out"
set +e; out=$("$g" accept sgl1x 2>&1); rc=$?; set -e
[ $rc -eq 1 ] && printf '%s' "$out" | grep -q 'code_length' || fail "global sigelo-agent accept sgl1x (exit $rc): $out"
ok "npm install -g --prefix: sigelo-agent invite --help prints the usage, accept sgl1x → code_length"
# Every sigelo-contact of the global install (the top-level one, sigelo-agent's own if npm nested one) finds the global
# sigelo-transfer (transfer-node.mjs rtcDirs: by name, every node_modules above).
found=0
for tn in $(find "$work/prefix" -path '*/sigelo-contact/transfer-node.mjs'); do
	out=$(node --input-type=module -e "const { pathToFileURL } = await import('node:url'); const m = await import(pathToFileURL(process.argv[1]).href); const r = await m.loadRtc(); console.log(r ? 'TURN_OK ' + r.TURN_OK : 'none')" "$tn" 2>&1)
	[ "$out" = 'TURN_OK true' ] || fail "global install: $tn loadRtc(): $out"
	found=$((found + 1))
done
[ $found -ge 1 ] || fail "global install: no sigelo-contact/transfer-node.mjs under the prefix"
ok "npm install -g --prefix with sigelo-transfer: each sigelo-contact there ($found) loads it, DTLS checks in place"

# 2b. sigelo-wallet: no keeper configured is a plain refusal, not a stack trace
set +e; out=$(npx -p sigelo-spend sigelo-wallet balance 2>&1); rc=$?; set -e
[ $rc -ne 0 ] || fail "sigelo-wallet balance without a keeper exited 0: $out"
printf '%s' "$out" | grep -q 'at .*\.js:[0-9]' && fail "sigelo-wallet balance: stack trace: $out"
ok "npx -p sigelo-spend sigelo-wallet balance (no keeper) → exit $rc: $(printf '%s' "$out" | head -1 | cut -c1-90)"
set +e; out=$(npx -p sigelo-spend sigelo-wallet --help 2>&1); set -e
printf '%s' "$out" | grep -q 'balance' || fail "sigelo-wallet --help does not name the verbs: $out"
ok "npx -p sigelo-spend sigelo-wallet --help names the verbs"
set +e; out=$(npx -p sigelo-spend sigelo-spend 2>&1); set -e
printf '%s' "$out" | grep -qi 'usage\|serve\|policy' || fail "sigelo-spend: $out"
ok "npx -p sigelo-spend sigelo-spend starts (prints its usage)"

# 2b'. the installer, from the same package: init a keeper over a wallet-rpc that is not there
#      (--no-systemd: unit files only), doctor says the install is valid and the wallet
#      unreachable (exit 2), licence show says free, and the frozen copy init made runs alone.
kd=$work/keeper
out=$(npx -p sigelo-spend sigelo-spend init --dir "$kd" --no-systemd --wallet-rpc http://127.0.0.1:1 --agent-token-file "$work/agent.token" 2>&1) || fail "sigelo-spend init: $out"
printf '%s' "$out" | grep -q '^  keeper DID    did:sigelo:' || fail "sigelo-spend init printed no keeper DID: $out"
printf '%s' "$out" | grep -qx 'You have a Monero wallet. Use only the `sigelo-wallet` command. You never see or need keys.' || fail "sigelo-spend init printed no agent snippet: $out"
for f in policy.json spend.key install.json systemd/sigelo-keeper-keeper.service app/node_modules/sigelo-spend/dist/cli.js app/node_modules/sigelo/dist/sigelo.js; do
	[ -f "$kd/$f" ] || fail "sigelo-spend init wrote no $f"
done
# the agent's token lives outside the keeper directory (--agent-token-file), 0600
[ -f "$work/agent.token" ] || fail "sigelo-spend init wrote no agent token at --agent-token-file"
[ -e "$kd/agent.token" ] && fail "sigelo-spend init wrote the agent token inside the keeper directory"
[ -e "$HOME/.config/systemd" ] && fail "sigelo-spend init --no-systemd wrote under \$HOME/.config/systemd"
ok "npx -p sigelo-spend sigelo-spend init --dir … --no-systemd --wallet-rpc http://127.0.0.1:1 (policy, key, token, unit, frozen copy)"
set +e; out=$(npx -p sigelo-spend sigelo-spend doctor --dir "$kd" 2>&1); rc=$?; set -e
[ $rc -eq 2 ] || fail "sigelo-spend doctor exited $rc, not 2 (valid, with warnings): $out"
printf '%s' "$out" | grep -q '^WARN wallet-rpc unreachable' || fail "sigelo-spend doctor did not report the wallet-rpc unreachable: $out"
printf '%s' "$out" | grep -q '^FAIL' && fail "sigelo-spend doctor found the install invalid: $out"
printf '%s' "$out" | tail -1 | grep -q '^INSTALL VALID' || fail "sigelo-spend doctor: $out"
ok "sigelo-spend doctor: the install is valid, the wallet-rpc unreachable (exit 2)"
out=$(npx -p sigelo-spend sigelo-spend licence show --dir "$kd" 2>&1) || fail "sigelo-spend licence show: $out"
printf '%s' "$out" | grep -q '^tier free (no licence.json)' || fail "sigelo-spend licence show does not say free: $out"
out=$(cd / && node "$kd/app/node_modules/sigelo-spend/dist/cli.js" licence show --dir "$kd" 2>&1) || fail "the frozen copy does not run: $out"
printf '%s' "$out" | grep -q '^tier free' || fail "the frozen copy: $out"
ok "sigelo-spend licence show: tier free; the frozen copy the unit runs answers the same from /"

# 2c. sigelo-mcp over stdio: the handshake, the tool list, the identity from 2a, and a wallet verb
#     that must reach the installed sigelo-spend, whose client answers TRY LATER "unreachable" for
#     the dead keeper URL (an import failure would be an error, not that code).
req='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pack-test","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sigelo_whoami","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sigelo_wallet_balance","arguments":{}}}'
out=$(printf '%s\n' "$req" | SIGELO_WALLET_URL=http://127.0.0.1:9 SIGELO_WALLET_TOKEN=x npx sigelo-mcp 2>"$work/mcp.err") || { cat "$work/mcp.err" >&2; fail "npx sigelo-mcp"; }
printf '%s' "$out" | node -e '
let s = ""; process.stdin.on("data", c => s += c).on("end", () => {
  const r = Object.fromEntries(s.trim().split("\n").map(l => JSON.parse(l)).map(m => [m.id, m]));
  const need = (c, m) => { if (!c) { console.error(m); process.exit(1); } };
  need(r[1]?.result?.serverInfo?.name === "sigelo", "initialize: " + JSON.stringify(r[1]));
  const names = (r[2]?.result?.tools ?? []).map(t => t.name);
  need(names.includes("sigelo_whoami") && names.includes("sigelo_wallet_balance") && names.includes("sigelo_invite"), "tools/list: " + names);
  need(JSON.stringify(r[3]?.result ?? {}).includes(process.argv[1]), "whoami: " + JSON.stringify(r[3]));
  const w = JSON.stringify(r[4] ?? {});
  need(r[4]?.result?.structuredContent?.code === "unreachable", "wallet_balance: " + w);   // sigelo-spend ran
  console.log(names.length);
});' "$d" > "$work/mcp.n" || { cat "$work/mcp.err" >&2; fail "sigelo-mcp stdio smoke (above)"; }
ok "npx sigelo-mcp (stdio): initialize, $(cat "$work/mcp.n") tools (sigelo_invite among them), whoami = $d, wallet verb → TRY LATER unreachable (dead keeper)"

# 2c'. sigelo-contact gone from the install (moved aside, then back), and one at the right version
#      above it, in $work/node_modules, where Node's own walk from $c would reach it, whose code
#      writes a marker: the verbs exit 1 saying to reinstall sigelo-agent, naming it, and the MCP
#      server lists no contact tools and says why on stderr, once; the marker is never written.
mv node_modules/sigelo-contact "$work/sigelo-contact.aside"
mkdir -p "$work/node_modules/sigelo-contact" && cp "$work/sigelo-contact.aside/package.json" "$work/node_modules/sigelo-contact/"
for f in carrier kdf invite; do printf "import { writeFileSync } from 'node:fs'; writeFileSync('%s', 'x');\n" "$work/above-ran" > "$work/node_modules/sigelo-contact/$f.mjs"; done
set +e; out=$(npx sigelo-agent contacts 2>&1); rc=$?; set -e
out=$(printf '%s\n' "$out" | grep -v '^npm notice ' || true)   # npm 12 notes each npx run on stderr
[ $rc -eq 1 ] && [ "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" = 1 ] && printf '%s' "$out" | grep -q 'need sigelo-contact, which comes with sigelo-agent: reinstall sigelo-agent' \
	&& printf '%s' "$out" | grep -q 'not loading .*node_modules.sigelo-contact, outside this package' || fail "sigelo-agent contacts without sigelo-contact (exit $rc): $out"
out=$(printf '%s\n' "$req" | head -3 | npx sigelo-mcp 2>"$work/mcp.err") || { cat "$work/mcp.err" >&2; fail "npx sigelo-mcp without sigelo-contact"; }
printf '%s' "$out" | grep -q '"sigelo_whoami"' && ! printf '%s' "$out" | grep -q 'sigelo_invite' || fail "sigelo-mcp without sigelo-contact: $out"
[ "$(grep -c 'no contact tools: they need sigelo-contact' "$work/mcp.err")" = 1 ] || fail "sigelo-mcp without sigelo-contact: stderr: $(cat "$work/mcp.err")"
[ ! -e "$work/above-ran" ] || fail "the sigelo-contact above the install ran"
rm -r "$work/node_modules"
mv "$work/sigelo-contact.aside" node_modules/sigelo-contact
ok "without sigelo-contact, one above the install: sigelo-agent contacts → exit 1, one line (reinstall sigelo-agent, names it); sigelo-mcp → no contact tools, one stderr line; neither ran it"

fi
# 2d. sigelo (the library and sigelo-offline). In the protocol's dist, the bundle is the library's own.
if [ $apps = 0 ]; then
	d=$(node --input-type=module -e '
import { keygen } from "sigelo";
import { writeFileSync } from "node:fs";
const g = keygen({ recovery: "sha256:" + "0".repeat(64) });
writeFileSync(process.argv[1], JSON.stringify({ v: "sigelo/0", typ: "bundle", genesis: g.genesis, rotations: [], bindings: [], attestations: [], issuers: [] }));
console.log(g.did);' "$work/bundle.json" 2>"$work/lib.err") || { cat "$work/lib.err" >&2; fail "import { keygen } from 'sigelo'"; }
fi
npx sigelo-offline new 2>/dev/null | grep -qE "^mnemonic +([a-z]+ ){24}[a-z]+\$" || fail "npx sigelo-offline new: no 25 words"
ok "npx sigelo-offline new prints a 25-word root"
node --input-type=module -e '
import { keygen, did, verify } from "sigelo";
import { readFileSync } from "node:fs";
const r = verify(JSON.parse(readFileSync(process.argv[1], "utf8")), Math.floor(Date.now() / 1000));
if (r.did !== process.argv[2]) { console.error(JSON.stringify(r)); process.exit(1); }
const g = keygen({ recovery: "sha256:" + "0".repeat(64) });
if (did(g.genesis) !== g.did || !g.did.startsWith("did:sigelo:")) process.exit(1);' "$work/bundle.json" "$d" 2>"$work/lib.err" \
	|| { cat "$work/lib.err" >&2; fail "import from 'sigelo': verify the agent's bundle"; }
ok "import { verify } from 'sigelo': the agent's bundle verifies to $d"

if [ $apps = 1 ]; then
# 2e. sigelo-recovery-kit: its own checks, run from the installed copy (scratch directories only;
#     the real-age ceremony part SKIPs where age, age-keygen or util-linux script are missing)
(cd "$c" && sh node_modules/sigelo-recovery-kit/test/run.sh) > "$work/kit.log" 2>&1 || { cat "$work/kit.log" >&2; fail "sigelo-recovery-kit test/run.sh from the installed copy"; }
tail -1 "$work/kit.log" | grep -q 'ALL PASS' || { cat "$work/kit.log" >&2; fail "sigelo-recovery-kit test/run.sh: no ALL PASS"; }
ok "sigelo-recovery-kit: test/run.sh from the installed copy → $(grep -c '^ok' "$work/kit.log") ok, $(grep -c '^SKIP' "$work/kit.log") skipped"

# 2f. sigelo-key-agent from the install: it loads sigelo and sigelo-agent by package name. Started on a
#     socket in a 0700 directory (--store-plain: no keychain here), an identity made in it signs, then stopped.
ka=$work/ka; mkdir -m 700 "$ka"
node_modules/.bin/sigelo-key-agent install-unit --print > "$ka/unit" 2>&1 && grep -q 'agent.mjs' "$ka/unit" || fail "sigelo-key-agent install-unit --print: $(cat "$ka/unit")"
node_modules/.bin/sigelo-key-agent start --socket "$ka/agent.sock" --store "$ka/store" --store-plain 2> "$ka/log" &
kapid=$!
trap 'kill "$kapid" 2>/dev/null || true; chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
i=0; until [ -S "$ka/agent.sock" ]; do i=$((i + 1)); [ $i -le 40 ] || { cat "$ka/log" >&2; fail "sigelo-key-agent start: no socket"; }; sleep 0.25; done
out=$(SIGELO_KEY_AGENT=$ka/agent.sock SIGELO_KEY_PROVIDER=agent SIGELO_IDENTITY=$ka/id.json npx sigelo-agent init --no-recovery 2>/dev/null) || fail "sigelo-agent init into the key agent: $out"
out=$(SIGELO_KEY_AGENT=$ka/agent.sock SIGELO_IDENTITY=$ka/id.json npx sigelo-agent keys status 2>&1) || fail "keys status through the key agent: $out"
printf '%s' "$out" | grep -q '"signs": true' && grep -q '"provider": "agent"' "$ka/id.json" && ! grep -q '"secret": "[0-9a-f]' "$ka/id.json" || fail "keys status through the key agent: $out"
kill "$kapid"; wait "$kapid" 2>/dev/null || true
ok "sigelo-key-agent from the install: install-unit --print, start, init (provider agent, no key in the file), keys status signs, stopped"
fi

# 3. Go (the protocol's dist)
if [ -f "$dist/sigelo-verify-src-$v.tar.gz" ]; then
mkdir -p "$work/go"
tar -xzf "$dist/sigelo-verify-src-$v.tar.gz" -C "$work/go"
src=$work/go/sigelo-verify-src-$v
(cd "$src/go" && CGO_ENABLED=0 GOFLAGS=-mod=readonly retry go build -o "$work/sigelo-verify" ./cmd/sigelo-verify) > "$work/go.log" 2>&1 \
	|| { cat "$work/go.log" >&2; fail "go build ./cmd/sigelo-verify from sigelo-verify-src-$v.tar.gz"; }
ok "go build ./cmd/sigelo-verify from sigelo-verify-src-$v.tar.gz"
"$work/sigelo-verify" --conformance "$src/test-vectors.json" > "$work/conf.log" 2>&1 || { tail -20 "$work/conf.log" >&2; fail "built sigelo-verify --conformance"; }
ok "built sigelo-verify --conformance: $(tail -1 "$work/conf.log")"
bin=$dist/sigelo-verify-$os-$arch; [ "$os" = windows ] && bin=$bin.exe
if [ -f "$bin" ]; then
	"$bin" --conformance "$dist/test-vectors.json" > "$work/conf2.log" 2>&1 || { tail -20 "$work/conf2.log" >&2; fail "$(basename "$bin") --conformance"; }
	ok "prebuilt $(basename "$bin") --conformance: $(tail -1 "$work/conf2.log")"
	"$bin" "$work/bundle.json" > "$work/verify.log" 2>&1 || { cat "$work/verify.log" >&2; fail "$(basename "$bin") on the agent's bundle"; }
	grep -q "$d" "$work/verify.log" || fail "$(basename "$bin"): bundle verified to another DID: $(cat "$work/verify.log")"
	ok "prebuilt $(basename "$bin") verifies the npm-installed agent's bundle → $d"
else
	echo "skip no prebuilt binary for $os/$arch"
fi
else
	echo "skip Go: no sigelo-verify-src-$v.tar.gz in $dist (the apps repository's release)"
fi

echo "ALL PASS ($n checks)"
