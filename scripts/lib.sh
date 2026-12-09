#!/usr/bin/env bash
# Shared helpers: disposable dev server, root/restricted token handling, and checks that never print tokens
set -uo pipefail

export VAULT_ADDR=http://127.0.0.1:8200
HERE=$(cd "$(dirname "$0")/.." && pwd)
VAULT=${VAULT_BIN:-$(command -v vault || echo "$HERE/bin/vault")}
PASSED=0
FAILED=0
ROOT_TOKEN=""
RESTRICTED_TOKEN=""
SERVER_PID=""
WORK=$(mktemp -d)
chmod 700 "$WORK"

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null
  ROOT_TOKEN=""; RESTRICTED_TOKEN=""
  rm -rf "$WORK"
}
trap cleanup EXIT

section() { printf '\n== %s\n' "$*"; }
pass() { PASSED=$((PASSED + 1)); printf 'PASS  %s\n' "$*"; }
fail() { FAILED=$((FAILED + 1)); printf 'FAIL  %s\n' "$*"; }

start_dev_server() {
  if curl -s -o /dev/null --max-time 2 "$VAULT_ADDR/v1/sys/health"; then
    echo "Something is already listening on $VAULT_ADDR; stop it so a fresh dev server can start." >&2; exit 2
  fi
  ROOT_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  "$VAULT" server -dev -dev-root-token-id="$ROOT_TOKEN" -dev-no-store-token > "$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 30); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$VAULT_ADDR/v1/sys/health")" = 200 ] && break
    sleep 0.5
  done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$VAULT_ADDR/v1/sys/health")" = 200 ] || { echo "Dev server did not start" >&2; exit 2; }
  echo "Fresh in-memory dev server started on $VAULT_ADDR (root token kept in memory only, not printed)"
}

as_root() { VAULT_TOKEN="$ROOT_TOKEN" "$VAULT" "$@"; }
as_restricted() { VAULT_TOKEN="$RESTRICTED_TOKEN" "$VAULT" "$@"; }

# Root-only HTTP helper for setup/inspection; prints status code, body to $WORK/root.json
root_http() { curl -s -o "$WORK/root.json" -w '%{http_code}' -H "X-Vault-Token: $ROOT_TOKEN" -X "$1" "$VAULT_ADDR/v1/$2"; }

# Restricted-token HTTP request; sets HTTP_CODE and HTTP_BODY_FILE
restricted_http() {
  local method=$1 path=$2 body=${3:-}
  HTTP_BODY_FILE="$WORK/resp.json"
  if [ -n "$body" ]; then
    HTTP_CODE=$(curl -s -o "$HTTP_BODY_FILE" -w '%{http_code}' -H "X-Vault-Token: $RESTRICTED_TOKEN" -H 'Content-Type: application/json' -X "$method" --data "$body" "$VAULT_ADDR/v1/$path")
  else
    HTTP_CODE=$(curl -s -o "$HTTP_BODY_FILE" -w '%{http_code}' -H "X-Vault-Token: $RESTRICTED_TOKEN" -X "$method" "$VAULT_ADDR/v1/$path")
  fi
}

# Expect an authorization denial: HTTP 403 with "permission denied"; anything else is a failure
http_denied() {
  local label=$1; shift
  restricted_http "$@"
  if [ "$HTTP_CODE" = 403 ] && grep -q 'permission denied' "$HTTP_BODY_FILE"; then
    pass "$label -> HTTP 403 permission denied"
  elif [ "${HTTP_CODE:0:1}" = 2 ]; then
    fail "$label -> UNEXPECTED SUCCESS (HTTP $HTTP_CODE)"
  else
    fail "$label -> HTTP $HTTP_CODE, not an authorization denial: $(jq -c .errors "$HTTP_BODY_FILE" 2>/dev/null)"
  fi
}

# Expect CLI permission denied (non-zero exit, Code: 403, permission denied)
cli_denied() {
  local label=$1; shift
  local out rc
  out=$(as_restricted "$@" 2>&1); rc=$?
  if [ $rc -ne 0 ] && grep -q 'Code: 403' <<<"$out" && grep -q 'permission denied' <<<"$out"; then
    pass "$label -> CLI Code: 403 permission denied ($(grep -o 'URL: [A-Z]* [^ ]*' <<<"$out" | sed "s#$VAULT_ADDR##" | head -n1))"
  elif [ $rc -eq 0 ]; then
    fail "$label -> UNEXPECTED SUCCESS (exit 0)"
  else
    fail "$label -> exit $rc but not a permission denial: $(head -n 3 <<<"$out" | tr '\n' ' ')"
  fi
}

summary() {
  section "Summary"
  echo "$PASSED passed, $FAILED failed"
  [ "$FAILED" -eq 0 ]
}
