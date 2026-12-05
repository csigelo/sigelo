#!/bin/sh
# SPDX-License-Identifier: MIT
# The release artifacts and their SHA256SUMS:
#
#   release/build.sh [outdir]          default outdir: release/dist
#
#   sigelo-<v>.tgz sigelo-contact-<v>.tgz sigelo-spend-<v>.tgz sigelo-agent-<v>.tgz sigelo-mcp-<v>.tgz
#   sigelo-recovery-kit-<v>.tgz        the six npm packages, as `npm publish` would upload them
#                                      (sigelo-spend carries the keeper installer, `sigelo-spend init`)
#   sigelo-key-agent-<v>.tgz           the seventh: the key agent (keyagent/), on npm from 0.1.15
#   sigelo-transfer-<v>.tgz            the eighth: the direct transfer lane (apps/transfer/, werift pinned), from 0.1.21
#   sigelo-verify-<os>-<arch>[.exe]    static verifier binaries: linux/darwin × amd64/arm64, windows/amd64
#   sigelo-verify-src-<v>.tar.gz       go/ + test-vectors.json + LICENSE: `go build ./cmd/sigelo-verify`
#   test-vectors.json                  the conformance target (`sigelo-verify --conformance`)
#   sigelo-<v>.cdx.json                the CycloneDX SBOM of all of it (release/sbom.mjs; same commit, same bytes)
#
# One script in both repositories: it builds what the tree holds (csigelo/sigelo: sigelo-verify, the
# vectors, sigelo-<v>.tgz; the apps repository: the other seven tarballs), and the SBOM of that.
# release/pack-test.sh installs all of it in an empty directory and runs it. At D1,
# once the npm account and the repository exist, the maintainer publishes exactly these files:
#
#   for t in sigelo sigelo-contact sigelo-spend sigelo-agent sigelo-mcp sigelo-recovery-kit sigelo-key-agent sigelo-transfer; do npm publish "$out/$t-<v>.tgz"; done
#   gh release create v<v> "$out"/sigelo-verify-* "$out"/test-vectors.json "$out"/SHA256SUMS
#
# `sigelo` first: the others depend on it (^<v>); `sigelo-contact` before `sigelo-agent`, which
# depends on it (^<v>), and `sigelo-mcp` and `sigelo-key-agent` on that; `sigelo-transfer` depends on none of them
# (sigelo-contact finds it beside itself at run time). Publishing a tarball runs no scripts, so
# the prepublishOnly guard in each package.json (which refuses a publish from a directory
# without SIGELO_PUBLISH=1) does not apply to it. `go install
# github.com/csigelo/sigelo/go/cmd/sigelo-verify@v<v>` works once the export carries that module path
# (release/publish.sh, SIGELO_GO_MODULE=github.com/csigelo/sigelo/go) and the tag go/v<v> is pushed.
#
# Everything is built from a fresh clone of HEAD, never from the working tree: uncommitted
# changes (yours, or another tool's) cannot reach an artifact, and the script says when there
# are any. The npm tarballs are packed there with the lockfiles (`npm ci --ignore-scripts`, then `npm pack`, whose prepack builds dist/ and whose
# release/prepack.mjs pins the `file:` sibling dependencies to ^<v>). npm writes fixed mtimes
# into the tar; release/normalize-tgz.mjs then replaces node's zlib output with stored deflate
# blocks, so the same commit and typescript give the same bytes whatever node builds them.
# The packages a tree holds carry one version; the build refuses otherwise. The seven apps move
# together; `sigelo` keeps its own (the apps may release alone, VERSIONING.md), so a tree holding
# both at different versions (the private one) is built from its two exports, never itself.
#
# Same commit + same Go toolchain ⇒ byte-identical binaries on any host: CGO off (no libc, no
# host C toolchain), -trimpath (no build paths), -buildid= and -s -w (no build ID, no symbol or
# DWARF tables), and GOFLAGS=-mod=readonly so go.sum is what is built. The VCS stamp the Go
# toolchain embeds (commit, commit time, and whether the tree was modified) is kept on
# purpose — `sigelo-verify --version` prints it — and is a function of the commit alone, since
# the clone it is built in is clean. SOURCE_DATE_EPOCH is
# the commit time; Go embeds no timestamps of its own, so it is used only to pin the output
# files' mtimes (an archive of them is then reproducible too).
#
# The Go version is part of the input: go/go.mod's `toolchain` line names it, and GOTOOLCHAIN below
# makes every builder use exactly that one (Go downloads it when it is not installed), so the
# bytes agree across hosts. Move the line to the latest patch release at each release (RELEASE.md).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/release/dist}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac

if [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
	echo "build.sh: the working tree has uncommitted changes; they are NOT in this build, which is HEAD." >&2
fi

commit=$(git -C "$root" rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct HEAD)
# The same instant as `touch -t` wants it, in UTC. `touch -d @N` is GNU/busybox only (macOS
# touch has no -d @); `touch -t` is POSIX, and git formats the commit time for it.
stamp=$(TZ=UTC0 git -C "$root" log -1 --format=%cd --date=format-local:%Y%m%d%H%M.%S HEAD)
export SOURCE_DATE_EPOCH CGO_ENABLED=0 GOFLAGS=-mod=readonly
# Nothing from the builder's own environment may reach the build.
# GOENV=off: a `go env -w` setting on this host (GOFLAGS, GOAMD64, …) must not change the output.
export GOENV=off GOAMD64=v1 GOARM64=v8.0 GOEXPERIMENT=

stage=$(mktemp -d "${TMPDIR:-/tmp}/sigelo-build.XXXXXX")
trap 'rm -rf "$stage"' EXIT
src=$stage/src
# --shared: the clone borrows the object store (nothing copied, nothing written to this repo).
git clone -q --shared --no-checkout "$root" "$src"
git -C "$src" -c advice.detachedHead=false checkout -q --detach "$commit"

# The packages this tree holds share one version (csigelo/sigelo: sigelo; the apps repository: the
# seven, in lockstep). A tree holding both is built only while they agree.
pkgs=
for p in ts apps/contact apps/keeper apps/agent apps/integrations/mcp apps/kit apps/keyagent apps/transfer; do
	[ -f "$src/$p/package.json" ] && pkgs="$pkgs $p"
done
[ -n "$pkgs" ] || { echo "build.sh: no package to build" >&2; exit 1; }
lead=${pkgs# }; lead=${lead%% *}
v=$(node -p 'require(process.argv[1]).version' "$src/$lead/package.json")
for p in $pkgs; do
	pv=$(node -p 'require(process.argv[1]).version' "$src/$p/package.json")
	[ "$pv" = "$v" ] || { echo "build.sh: $p/package.json is $pv, $lead/package.json is $v; one tree builds one version: build each repository's export (release/publish.sh)" >&2; exit 1; }
done
name_of() { case $1 in ts) echo sigelo ;; apps/contact) echo sigelo-contact ;; apps/keeper) echo sigelo-spend ;; apps/agent) echo sigelo-agent ;; apps/integrations/mcp) echo sigelo-mcp ;; apps/kit) echo sigelo-recovery-kit ;; apps/keyagent) echo sigelo-key-agent ;; apps/transfer) echo sigelo-transfer ;; esac; }
has() { [ -f "$out/$1-$v.tgz" ]; }

rm -rf "$out"
mkdir -p "$out"

# Go first, while the clone is exactly the commit (the VCS stamp records "modified" otherwise;
# node_modules/ and dist/ are gitignored, but nothing is left to chance).
if [ -d "$src/go" ]; then
cd "$src/go"
GOTOOLCHAIN=$(awk '$1 == "toolchain" { print $2 }' go.mod); [ -n "$GOTOOLCHAIN" ] || { echo "go/go.mod: no toolchain line" >&2; exit 1; }
export GOTOOLCHAIN
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
	os=${target%/*} arch=${target#*/}
	ext=; [ "$os" = windows ] && ext=.exe
	bin=sigelo-verify-$os-$arch$ext
	GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w -buildid=' -o "$out/$bin" ./cmd/sigelo-verify
done
git -C "$src" archive --format=tar.gz --prefix="sigelo-verify-src-$v/" -o "$out/sigelo-verify-src-$v.tar.gz" HEAD go test-vectors.json LICENSE
cp "$src/test-vectors.json" "$out/test-vectors.json"
fi

# npm: flaky networks are the norm on some builders; npm ci is retried, never skipped.
retry() { n=1; until "$@"; do [ $n -ge 3 ] && return 1; n=$((n + 1)); echo "build.sh: retry $n: $*" >&2; sleep 5; done; }
for p in $pkgs; do
	# mcp, kit, keyagent and transfer have no build step: their pack only reads their siblings' package.json, so no install.
	# contact has none either, but runtime dependencies: npm ci checks its lockfile against them.
	case $p in apps/integrations/mcp|apps/kit|apps/keyagent|apps/transfer) ;; *) (cd "$src/$p" && retry npm ci --ignore-scripts --no-audit --no-fund --silent) ;; esac
	(cd "$src/$p" && npm pack --silent --pack-destination "$out" >/dev/null)
done
node "$src/release/normalize-tgz.mjs" "$out"/*.tgz
for p in $pkgs; do
	t=$(name_of "$p")
	[ -f "$out/$t-$v.tgz" ] || { echo "build.sh: npm pack made no $t-$v.tgz" >&2; exit 1; }
	# the published manifest must name no sibling directory
	if tar -xzOf "$out/$t-$v.tgz" package/package.json | grep -q '"file:'; then
		echo "build.sh: $t-$v.tgz still has a file: dependency" >&2; exit 1
	fi
done
# The bare package answers `sigelo` with where the CLI is (ts/src/nocli.ts): agents took sigelo-offline for it.
! has sigelo || tar -tzf "$out/sigelo-$v.tgz" | grep -qx package/dist/nocli.js || { echo "build.sh: sigelo-$v.tgz has no dist/nocli.js" >&2; exit 1; }
# The installer ships inside sigelo-spend (it is the same package: `sigelo-spend init`), the tests do not.
if has sigelo-spend; then
listing=$(tar -tzf "$out/sigelo-spend-$v.tgz")
for f in cli daemontls init licence rpcrange service; do
	printf '%s\n' "$listing" | grep -qx "package/dist/$f.js" || { echo "build.sh: sigelo-spend-$v.tgz has no dist/$f.js" >&2; exit 1; }
done
if printf '%s\n' "$listing" | grep -q 'package/dist/test\.'; then echo "build.sh: sigelo-spend-$v.tgz carries the tests (and the test vendor key)" >&2; exit 1; fi
fi
# The key agent: its modules, units and protocol fixture, never its tests.
if has sigelo-key-agent; then
listing=$(tar -tzf "$out/sigelo-key-agent-$v.tgz")
for f in agent.mjs protocol.mjs policy.mjs store.mjs units/sigelo-key-agent.service fixtures/protocol-v0.json LICENSE; do
	printf '%s\n' "$listing" | grep -qx "package/$f" || { echo "build.sh: sigelo-key-agent-$v.tgz has no $f" >&2; exit 1; }
done
if printf '%s\n' "$listing" | grep -q 'package/test\.mjs'; then echo "build.sh: sigelo-key-agent-$v.tgz carries the tests" >&2; exit 1; fi
fi
# sigelo-transfer: rtc.mjs refuses to load without dtls-verify.mjs's checks, so both ship; its tests do not; werift exact.
if has sigelo-transfer; then
listing=$(tar -tzf "$out/sigelo-transfer-$v.tgz")
for f in rtc.mjs dtls-verify.mjs README.md LICENSE; do
	printf '%s\n' "$listing" | grep -qx "package/$f" || { echo "build.sh: sigelo-transfer-$v.tgz has no $f" >&2; exit 1; }
done
if printf '%s\n' "$listing" | grep -q 'package/test-'; then echo "build.sh: sigelo-transfer-$v.tgz carries the tests" >&2; exit 1; fi
tar -xzOf "$out/sigelo-transfer-$v.tgz" package/package.json | grep -q '"werift": "[0-9][0-9.]*"' || { echo "build.sh: sigelo-transfer-$v.tgz: werift not pinned to one version" >&2; exit 1; }
fi
# The SBOM: the npm lockfiles and the Go build list of this commit, nothing of this host (release/sbom.mjs).
node "$src/release/sbom.mjs" "$src" > "$out/sigelo-$v.cdx.json"
cd "$out"
vec=; [ -f test-vectors.json ] && vec=test-vectors.json
TZ=UTC0 touch -t "$stamp" sigelo-* $vec
# sha256sum's own format, sorted by name: `sha256sum -c SHA256SUMS` checks it.
if command -v sha256sum >/dev/null 2>&1; then sum='sha256sum'; else sum='shasum -a 256'; fi
$sum sigelo-* $vec | LC_ALL=C sort -k2 > SHA256SUMS
TZ=UTC0 touch -t "$stamp" SHA256SUMS

echo "commit $commit (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
echo "$(go version 2>/dev/null || echo 'no go'); node $(node --version); npm $(npm --version)"
cat SHA256SUMS
