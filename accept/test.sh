#!/bin/sh
# SPDX-License-Identifier: MIT
# accept/test.sh — starts the three drop-ins' example servers (Express, Flask, net/http) on random
# loopback ports and drives each with a real sigelo agent: accept, replay, tampered sig, wrong bundle,
# rotated-away key, rotation, bare genesis, forged nonce, wrong DID; then accept/pass/test.mjs (the agent
# pass door, loopback only). `--remote` adds the Python drop-in
# against the remote verifier https://sigelo.io/world/verify (network). Needs node, go, python3.
# The agent is the sigelo-agent CLI: SIGELO_AGENT_CLI, else apps/agent's where this tree holds it
# (the apps repository's), else sigelo-agent from npm (the version of ts/package.json, else the latest).
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(dirname "$here")
tmp=$(mktemp -d); pids=""
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"' EXIT INT TERM
[ -f "$root/ts/dist/sigelo.js" ] || (cd "$root/ts" && npm ci --silent && npx tsc)
if [ -z "${SIGELO_AGENT_CLI:-}" ] && [ -d "$root/apps/agent" ]; then
  [ -f "$root/apps/agent/dist/cli.js" ] || (cd "$root/apps/agent" && npm ci --silent && npm run build --silent)
  SIGELO_AGENT_CLI=$root/apps/agent/dist/cli.js
elif [ -z "${SIGELO_AGENT_CLI:-}" ]; then
  v=$(node -p 'require(process.argv[1]).version' "$root/ts/package.json")
  npm install --prefix "$tmp/agent" --ignore-scripts --no-audit --no-fund --silent "sigelo-agent@$v" 2>/dev/null \
    || npm install --prefix "$tmp/agent" --ignore-scripts --no-audit --no-fund --silent sigelo-agent
  SIGELO_AGENT_CLI=$tmp/agent/node_modules/sigelo-agent/dist/cli.js
fi
export SIGELO_AGENT_CLI
(cd "$here/node" && npm install --no-audit --no-fund --silent)
(cd "$here/pass" && npm install --no-audit --no-fund --silent)
(cd "$root/go" && go build -o "$tmp/sigelo-verify" ./cmd/sigelo-verify)
(cd "$here/go" && go vet ./... && go build -o "$tmp/accept-example" ./example)
py=python3
if ! python3 -c 'import flask, cryptography' 2>/dev/null; then   # the one dependency (+ flask for the example), in a venv
  py="$here/.venv/bin/python"; [ -x "$py" ] || python3 -m venv "$here/.venv"
  "$py" -c 'import flask, cryptography' 2>/dev/null || PIP_DISABLE_PIP_VERSION_CHECK=1 "$py" -m pip install -q flask cryptography
fi
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
pn=$(port); (cd "$here/node" && PORT=$pn exec node example.mjs) >"$tmp/node.log" 2>&1 & pids="$pids $!"
pp=$(port); (cd "$here/python" && PORT=$pp SIGELO_VERIFY="$tmp/sigelo-verify" exec "$py" example.py) >"$tmp/py.log" 2>&1 & pids="$pids $!"
pg=$(port); PORT=$pg "$tmp/accept-example" >"$tmp/go.log" 2>&1 & pids="$pids $!"
set -- node=http://127.0.0.1:$pn python=http://127.0.0.1:$pp go=http://127.0.0.1:$pg ${1:+"$1"}
if [ "${4:-}" = --remote ]; then
  pr=$(port); (cd "$here/python" && PORT=$pr SIGELO_VERIFY=https://sigelo.io/world/verify exec "$py" example.py) >"$tmp/pyr.log" 2>&1 & pids="$pids $!"
  set -- "$1" "$2" "$3" python-remote=http://127.0.0.1:$pr
fi
node "$here/test.mjs" "$@" || { tail -n 20 "$tmp"/*.log; exit 1; }
(cd "$here/pass" && node test.mjs)
