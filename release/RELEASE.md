# Cutting a release

Two repositories, one `<v>`: the protocol (csigelo/sigelo, clone ../sigelo-public), then the apps
(csigelo/sigelo-apps, ../sigelo-apps-public), which take `sigelo@<v>` from npm. Artefacts are built
from a PUBLIC clone, never the private tree. `$S`: a scratch directory.

1. Private repo: every package.json, lockfile and `apps/integrations/mcp/server.json` at `<v>`; go/go.mod
   `toolchain` at the latest Go patch (build.sh enforces it); CHANGELOG.md `## v<v> — <date>`;
   VERSIONING.md status line; site footnotes; apps/android/app/build.gradle `versionName '<v>'`,
   `versionCode` + 1 (apps/android/FDROID.md). `node site/build.mjs && node site/test/run.mjs`,
   `node apps/plugins/build.mjs --check` and `sh release/test-release.sh` pass. Commit.
2. Protocol: sync and push ("Sync commands", `--check-public` first; not `--apps` yet).
3. In ../sigelo-public at that commit: `sh release/build.sh $S/a`, `sh release/build.sh $S/b`;
   `cmp $S/a/SHA256SUMS $S/b/SHA256SUMS` silent; `sh release/pack-test.sh $S/a` ends `ALL PASS (<n> checks)`.
4. Tag that commit `v<v>` and `go/v<v>` (VERSIONING §4):
   `TZ=UTC GIT_COMMITTER_DATE="$(date -u +%s) +0000" git -c user.name=csigelo -c
   user.email=contact@sigelo.io -c gpg.format=ssh -c user.signingkey=~/.ssh/sigelo_release_signing tag -s v<v> -m '…'`,
   the message's last line `sha256sums: <sha256 of $S/a/SHA256SUMS>`; `git cat-file -p v<v>` shows
   `+0000`. `git push origin v<v> go/v<v>`: release.yml builds, attests, makes the pre-release.
   `sh release/sign-release.sh v<v> $S/a` writes `$S/a/release.json` (refuses another SHA256SUMS).
5. `gh release upload v<v> $S/a/release.json`, `sh release/verify-release.sh --strict v<v>`, then
   `gh release edit v<v> --prerelease=false --latest`.
6. From nothing, in a scratch GOPATH: `GOFLAGS=-mod=mod go install
   github.com/csigelo/sigelo/go/cmd/sigelo-verify@v<v>` (`GOPROXY=direct` if the proxy lags),
   `sigelo-verify --conformance test-vectors.json`; one `gh release download` binary against SHA256SUMS.
7. Read the tag's conformance.yml run; `gh workflow run macos.yml -R csigelo/sigelo --ref v<v>`; record both.
8. `gh workflow run npm-publish.yml -R csigelo/sigelo -f tag=v<v>` publishes `sigelo` (OIDC, npm
   11.21.1; only if SHA256SUMS equals the release's; idempotent). `npm view sigelo@<v>` before step 9.
9. Apps: `--apps` sync and push. In ../sigelo-apps-public (`npm ci`): steps 3-5 with `$S/p`, `$S/q`
   (one tag, `v<v>`; release-apps.yml builds the unsigned APK beside); the APK, signed offline into
   `$S/p/sigelo-<v>.apk` (apk-ceremony.md): `sh release/sign-release.sh v<v> $S/p --apk
   $S/p/sigelo-<v>.apk <cert_sha256> --unsigned <unsigned.apk>`; `gh release upload v<v>
   $S/p/sigelo-<v>.apk $S/p/release.json`; verify, latest; then `gh workflow run npm-publish.yml -R
   csigelo/sigelo-apps -f tag=v<v>` (the seven). A new package has no trusted publisher: `npm publish
   <pkg>-<v>.tgz` once by token, add the publisher, dispatch.
10. `gh workflow run mcp-registry.yml -R csigelo/sigelo-apps`; `site/deploy/mirror-release.sh v<v>
   <host-alias>`; commit its SHA256SUMS; deploy.

## Nightly on the maintainer's host

A nightly timer runs `sigelo-nightly` (not in this repository) on a clean clone of the
private HEAD, offline: the ts, Go (with `--conformance` and `--impl` on the ts candidate), moadim,
spend (`SIGELO_TEST_NO_LIVE=1`), mcp, world, accept and kit suites, the schema, doc budget and
site checks, `npm run sim`; crosscheck (no offline mode) runs by hand.
Each run leaves a log and a summary line; a failure leaves `FAILED` and at most one
notification a day, success none.

## Signing (from v0.1.1; v0.1.0 is unsigned)

- **Tag**: SSH signature by `~/.ssh/sigelo_release_signing`; public half `release/allowed_signers`
  (principal `csigelo@users.noreply.github.com`) = https://sigelo.io/.well-known/sigelo-release-signers.
- **Artefacts**: `release/sign-release.sh <tag> <dir>` refuses an unsigned tag and writes
  `release.json`: a bundle of the release identity
  did:sigelo:zE1ikihiqKQ7KoFL492kfFrJdUSzPeHNunGnMXLqgVfci (genesis `release/release-identity.json`
  = /.well-known/sigelo-release-identity.json; key `~/.config/sigelo/release.local.json` or
  `SIGELO_RELEASE_IDENTITY`) with one self-issued attestation, ctx `sigelo.io/release`, claims
  `{tag, commit, sha256sums_sha256, files}`. An attestation, not a new `typ`, so shipped verifiers
  check it with no wire change.
- **Check**: `release/verify-release.sh [--strict] <tag> [dir | url]`: SHA256SUMS, release.json at its `iat`,
  the tag, the APK; from v2 the tag digest, provenance, cosign (RELEASE-v2.md §5). One APK: `release/apk-check.sh`.
- **APK**: its own RSA key (Android takes no Ed25519), made once offline; `release.json` signs
  `apk: {file, sha256, cert_sha256, version}` (release/apk-ceremony.md).
- The long-term release key is to be derived as `k(S, "sigelo/v1/release/ed25519/<n>")` and enter
  as a voluntary rotation, so the pinned genesis holds. Its recovery key
  (`~/.config/sigelo/release-recovery.key`) is kept offline.

## Sync commands

From the private repository, `A='csigelo <csigelo@users.noreply.github.com>'`:

```sh
sh release/publish.sh --check-public
SIGELO_AUTHOR="$A" SIGELO_GO_MODULE=github.com/csigelo/sigelo/go sh release/publish.sh
SIGELO_AUTHOR="$A" sh release/publish.sh --apps ../sigelo-apps-public
for r in sigelo-public sigelo-apps-public; do GIT_SSH_COMMAND='ssh -i ~/.ssh/sigelo_ed25519 -o IdentitiesOnly=yes' git -C ../$r push; done
```

Never exported: internal planning. `--apps` pins npm `sigelo@<v>`.
