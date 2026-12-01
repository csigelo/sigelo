**Pre-release.** The apps of sigelo, AGPL-3.0-only; the protocol (wire `sigelo/0`, not frozen) is at https://github.com/csigelo/sigelo. No third-party security review yet.

Built from commit `@COMMIT@` by two CI runners and the maintainer's host; all three agree on `SHA256SUMS`.

Install:

```sh
npx -y sigelo-mcp@@V@
npm i -g sigelo-agent@@V@
```

Check this release: `sh release/verify-release.sh @TAG@` in a clone (after `npm ci`). Provenance: `gh attestation verify <file> -R csigelo/sigelo-apps`. Checksums: `cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json`. SBOM: `sigelo-@V@.cdx.json`.

The Android APK and `release.json` are added after the offline signing.

```
@SUMS@
```

Changes: https://github.com/csigelo/sigelo-apps/blob/@TAG@/CHANGELOG.md
