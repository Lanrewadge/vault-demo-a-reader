#!/usr/bin/env bash
# Explanatory only: shows what the inherited secret/data/* read+update policy allows, on its own fresh dev server
source "$(dirname "$0")/lib.sh"

observe() {
  local label=$1; shift
  restricted_http "$@"
  if [ "${HTTP_CODE:0:1}" = 2 ]; then printf 'ALLOWED  %-62s HTTP %s\n' "$label" "$HTTP_CODE"
  else printf 'DENIED   %-62s HTTP %s %s\n' "$label" "$HTTP_CODE" "$(jq -c .errors "$HTTP_BODY_FILE" 2>/dev/null)"; fi
}

start_dev_server
as_root policy write inherited-broad "$HERE/policy/inherited-broad.hcl" > /dev/null
RESTRICTED_TOKEN=$(as_root token create -policy=inherited-broad -no-default-policy -field=token)
echo "Token policies: $(as_root token lookup -format=json "$RESTRICTED_TOKEN" | jq -c .data.policies)"

section "Absent secrets (inherited policy)"
observe "create demo-a (POST secret/data/demo-a)" POST secret/data/demo-a '{"data":{"value":"dummy"}}'
observe "create other-app (POST secret/data/other-app)" POST secret/data/other-app '{"data":{"value":"dummy"}}'

section "Existing secrets (inherited policy)"
as_root kv put -mount=secret demo-a value=dummy-a > /dev/null
as_root kv put -mount=secret demo-b value=dummy-b > /dev/null
observe "read demo-a (GET secret/data/demo-a)" GET secret/data/demo-a
observe "read demo-b - another app's secret (GET secret/data/demo-b)" GET secret/data/demo-b
observe "overwrite demo-b (POST secret/data/demo-b)" POST secret/data/demo-b '{"data":{"value":"attacker-chosen"}}'
observe "read demo-b version 1 history (GET secret/data/demo-b?version=1)" GET "secret/data/demo-b?version=1"
observe "list secret names (LIST secret/metadata)" LIST secret/metadata
observe "list ACL policies (LIST sys/policies/acl)" LIST sys/policies/acl
root_http GET secret/metadata/demo-b > /dev/null
echo "(root check) demo-b current_version is now $(jq -r .data.current_version "$WORK/root.json")"

section "Path distinction: same read, policy written on the CLI-style path"
printf 'path "secret/demo-a" {\n  capabilities = ["read"]\n}\n' > "$WORK/wrong.hcl"
as_root policy write wrong-path "$WORK/wrong.hcl" > /dev/null
RESTRICTED_TOKEN=$(as_root token create -policy=wrong-path -no-default-policy -field=token)
observe "read demo-a with policy on secret/demo-a (GET secret/data/demo-a)" GET secret/data/demo-a
