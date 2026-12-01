# Documents

[WHY.md](WHY.md): what sigelo gives an agent, in one page.

## The protocol

- [SPEC.md](../SPEC.md): the protocol, the source of truth.
- [test-vectors.json](../test-vectors.json) and [schema/](../schema/): the conformance target.
- [ts/](../ts/README.md) and [go/](../go/README.md): the two implementations.
- [accept/](../accept/README.md): accept a sigelo identity on a site.
- [DID method entry](../release/did-method-entry.json): `did:sigelo`.
- [THREAT-MODEL.md](../THREAT-MODEL.md): what it defends against, and what not.

## The apps

In [csigelo/sigelo-apps](https://github.com/csigelo/sigelo-apps) (AGPL-3.0); the protocol here is MIT.

- [QUICKSTART.md](QUICKSTART.md): one identity through its whole lifecycle.
- [Phone app](https://github.com/csigelo/sigelo-apps/blob/main/apps/android/README.md), [desktop](https://github.com/csigelo/sigelo-apps/blob/main/apps/gtk/README.md), [web](https://github.com/csigelo/sigelo-apps/blob/main/apps/web/README.md).
- [Agent CLI](https://github.com/csigelo/sigelo-apps/blob/main/apps/agent/README.md), [MCP and frameworks](https://github.com/csigelo/sigelo-apps/blob/main/apps/integrations/README.md).
- [Keeper](https://github.com/csigelo/sigelo-apps/blob/main/apps/keeper/README.md) and [MONERO.md](MONERO.md): payments.
- [Recovery kit](https://github.com/csigelo/sigelo-apps/blob/main/apps/kit/README.md).
- [Relay client](https://github.com/csigelo/sigelo-apps/blob/main/apps/contact/README.md), [the relay](https://github.com/csigelo/sigelo-apps/tree/main/relay).

## Project

- [CHANGELOG.md](../CHANGELOG.md), [VERSIONING.md](../VERSIONING.md), [SECURITY.md](../SECURITY.md).
- [Self-review, 2026-09](self-review-2026-09.md).
- [INCIDENT.md](INCIDENT.md): the runbook for a compromised keeper.
- [Cutting a release](../release/RELEASE.md); [test harnesses](../tools/README.md).
