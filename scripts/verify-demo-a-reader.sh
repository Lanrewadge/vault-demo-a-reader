#!/usr/bin/env bash
# Starts a fresh dev server, installs demo-a-reader, and runs every required permission check with the restricted token
source "$(dirname "$0")/lib.sh"

section "Environment"
echo "Vault: $("$VAULT" version)"
echo "curl: $(curl --version | head -n 1)"
echo "jq: $(jq --version)"
start_dev_server

section "Root setup: confirm secret/ is KV v2"
as_root secrets list -detailed -format=json > "$WORK/mounts.json"
echo "vault secrets list -detailed, secret/ row: $(as_root secrets list -detailed | grep '^secret/' | awk '{print $1, $2}') ... $(as_root secrets list -detailed | grep '^secret/' | grep -o 'map\[[^]]*\]')"
kv_version=$(jq -r '."secret/".options.version' "$WORK/mounts.json")
kv_type=$(jq -r '."secret/".type' "$WORK/mounts.json")
[ "$kv_type" = kv ] && [ "$kv_version" = 2 ] && pass "secret/ is type=kv, options.version=2" || fail "secret/ is type=$kv_type version=$kv_version"

section "Root setup: install policies and create the restricted token"
as_root policy write demo-a-reader "$HERE/policy/demo-a-reader.hcl"
echo 'path "secret/data/assessment-placeholder" { capabilities = ["read"] }' > "$WORK/existing.hcl"
as_root policy write assessment-existing "$WORK/existing.hcl"
[ "$(root_http GET sys/policies/acl/assessment-new)" = 404 ] && echo "assessment-new is absent (404 for root)"
echo "Installed ACL policies: $(as_root policy list | tr '\n' ' ')"

as_root token create -policy=demo-a-reader -no-default-policy -format=json > "$WORK/token.json"
RESTRICTED_TOKEN=$(jq -r .auth.client_token "$WORK/token.json")
echo "Token creation response (policy names only, token not shown):"
jq '{policies: .auth.policies, token_policies: .auth.token_policies, identity_policies: .auth.identity_policies}' "$WORK/token.json"
policies=$(jq -c '[.auth.policies, .auth.token_policies, (.auth.identity_policies // [])]' "$WORK/token.json")
rm -f "$WORK/token.json"
[ "$policies" = '[["demo-a-reader"],["demo-a-reader"],[]]' ] \
  && pass "restricted token policies are exactly [\"demo-a-reader\"] (no default, root, broad or identity policy)" \
  || fail "restricted token has unexpected policies: $policies"

section "Phase 1 - restricted token, both secrets absent: creation must be denied"
for name in demo-a demo-b; do
  [ "$(root_http GET "secret/metadata/$name")" = 404 ] && echo "(root check) secret/$name does not exist"
done
cli_denied "create demo-a (vault kv put -mount=secret demo-a value=dummy)" kv put -mount=secret demo-a value=dummy
cli_denied "create demo-b (vault kv put -mount=secret demo-b value=dummy)" kv put -mount=secret demo-b value=dummy
http_denied "create demo-a (POST /v1/secret/data/demo-a)" POST secret/data/demo-a '{"data":{"value":"dummy"}}'
http_denied "create demo-b (POST /v1/secret/data/demo-b)" POST secret/data/demo-b '{"data":{"value":"dummy"}}'
for name in demo-a demo-b; do
  [ "$(root_http GET "secret/metadata/$name")" = 404 ] && pass "(root check) secret/$name still does not exist" || fail "secret/$name was created"
done

section "Root setup: seed both secrets with dummy values"
as_root kv put -mount=secret demo-a value=dummy-a > /dev/null && echo "secret/demo-a created (version 1)"
as_root kv put -mount=secret demo-b value=dummy-b > /dev/null && echo "secret/demo-b created (version 1)"

section "Phase 2 - restricted token, both secrets exist"
out=$(as_restricted kv get -mount=secret -format=json demo-a 2>&1)
if [ $? -eq 0 ] && [ "$(jq -r .data.data.value <<<"$out")" = dummy-a ]; then
  pass "read demo-a (vault kv get -mount=secret demo-a) -> success, keys: $(jq -r '.data.data | keys | join(",")' <<<"$out"), value: <redacted dummy>"
else
  fail "read demo-a via CLI -> $(head -n 3 <<<"$out" | tr '\n' ' ')"
fi
restricted_http GET secret/data/demo-a
if [ "$HTTP_CODE" = 200 ] && [ "$(jq -r .data.data.value "$HTTP_BODY_FILE")" = dummy-a ]; then
  pass "read demo-a (GET /v1/secret/data/demo-a) -> HTTP 200, version $(jq -r .data.metadata.version "$HTTP_BODY_FILE"), value: <redacted dummy>"
else
  fail "read demo-a via HTTP -> HTTP $HTTP_CODE"
fi
cli_denied "read demo-b (vault kv get -mount=secret demo-b)" kv get -mount=secret demo-b
http_denied "read demo-b (GET /v1/secret/data/demo-b)" GET secret/data/demo-b
cli_denied "update demo-a (vault kv put -mount=secret demo-a value=dummy)" kv put -mount=secret demo-a value=dummy
cli_denied "update demo-b (vault kv put -mount=secret demo-b value=dummy)" kv put -mount=secret demo-b value=dummy
http_denied "update demo-a (POST /v1/secret/data/demo-a)" POST secret/data/demo-a '{"data":{"value":"dummy"}}'
http_denied "update demo-b (POST /v1/secret/data/demo-b)" POST secret/data/demo-b '{"data":{"value":"dummy"}}'

section "Phase 3 - restricted token, ACL policy administration must be denied"
NEW_POLICY='{"policy":"path \"secret/data/assessment-new\" {\n  capabilities = [\"read\"]\n}\n"}'
http_denied "list ACL policies (LIST /v1/sys/policies/acl)" LIST sys/policies/acl
http_denied "read assessment-existing (GET /v1/sys/policies/acl/assessment-existing)" GET sys/policies/acl/assessment-existing
http_denied "create assessment-new (POST /v1/sys/policies/acl/assessment-new)" POST sys/policies/acl/assessment-new "$NEW_POLICY"
http_denied "update assessment-existing (POST /v1/sys/policies/acl/assessment-existing)" POST sys/policies/acl/assessment-existing "$NEW_POLICY"
http_denied "delete assessment-existing (DELETE /v1/sys/policies/acl/assessment-existing)" DELETE sys/policies/acl/assessment-existing
printf 'path "secret/data/assessment-new" {\n  capabilities = ["read"]\n}\n' > "$WORK/new.hcl"
cli_denied "list ACL policies (vault policy list)" policy list
cli_denied "read assessment-existing (vault policy read)" policy read assessment-existing
cli_denied "create assessment-new (vault policy write)" policy write assessment-new "$WORK/new.hcl"
cli_denied "update assessment-existing (vault policy write)" policy write assessment-existing "$WORK/new.hcl"
cli_denied "delete assessment-existing (vault policy delete)" policy delete assessment-existing

section "Root post-checks: denied requests changed nothing"
for name in demo-a demo-b; do
  root_http GET "secret/metadata/$name" > /dev/null
  v=$(jq -r .data.current_version "$WORK/root.json")
  [ "$v" = 1 ] && pass "(root check) secret/$name is still at version 1" || fail "secret/$name is at version $v"
done
root_http GET sys/policies/acl/assessment-existing > /dev/null
grep -q assessment-placeholder "$WORK/root.json" && pass "(root check) assessment-existing exists and is unchanged" || fail "assessment-existing was changed or deleted"
[ "$(root_http GET sys/policies/acl/assessment-new)" = 404 ] && pass "(root check) assessment-new was not created" || fail "assessment-new exists"

summary
