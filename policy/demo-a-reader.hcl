# demo-a deployment job: read the demo-a KV v2 secret only (CLI: vault kv get -mount=secret demo-a)
path "secret/data/demo-a" {
  capabilities = ["read"]
}
