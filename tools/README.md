# tools/

Test harnesses. Run from the repository root, with `ts/` built (`cd ts && npm ci && npx tsc`).

| Path | What | Run |
|---|---|---|
| [`docs-test/`](docs-test/README.md) | word budgets, docs-only comprehension rounds | `node tools/docs-test/check-budgets.mjs` |

Simulations (`tools/sim/`), the two-machine demo (`tools/demo/`) and the provenance gate
(`tools/gate/`) are in [csigelo/sigelo-apps](https://github.com/csigelo/sigelo-apps/tree/main/tools).
