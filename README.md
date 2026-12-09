# Least-privilege Vault policy for the demo-a deployment job

## Contents

| Path | Purpose |
|---|---|
| [`policy/demo-a-reader.hcl`](policy/demo-a-reader.hcl) | The corrected policy (submitted) |
| [`scripts/verify-demo-a-reader.sh`](scripts/verify-demo-a-reader.sh) | Repeatable check: starts a fresh dev server, sets up as root, runs every required check with the restricted token |
| [`scripts/lib.sh`](scripts/lib.sh) | Shared helpers (dev server lifecycle, check functions) |
| [`evidence/verify-demo-a-reader.txt`](evidence/verify-demo-a-reader.txt) | Redacted output of the check (30 passed, 0 failed) |
| [`scripts/inherited-demo.sh`](scripts/inherited-demo.sh), [`evidence/inherited-policy-comparison.txt`](evidence/inherited-policy-comparison.txt) | Supporting evidence: what the old policy actually allows |
| [`policy/inherited-broad.hcl`](policy/inherited-broad.hcl) | The inherited policy, used only by the comparison script |

## Policy decision

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

The deployment job only needs to read the current demo-a credentials. The policy therefore names one exact path, no glob, and grants one capability, `read`. It doesn't need `create`, `update`, `patch` or `delete` (the job never writes), `list` (the job already knows the secret's name), `metadata/` access, or anything under `sys/`.

### What the inherited policy allowed

```hcl
path "secret/data/*" { capabilities = ["read", "update"] }
```

Results from [`evidence/inherited-policy-comparison.txt`](evidence/inherited-policy-comparison.txt), on a fresh dev server:

| Request with the inherited policy | Result | Why |
|---|---|---|
| Write to an **absent** secret (`demo-a`, `other-app`) | 403 | KV v2 checks whether the key exists: a write to a new key needs `create`, which the policy doesn't grant |
| Read **any existing** secret, e.g. another app's `demo-b` | 200 | `read` on `secret/data/*` covers every secret in the mount |
| Read **older versions** (`?version=1`) | 200 | Same `data/` path, so earlier values (e.g. rotated-out credentials) can still be read |
| **Overwrite any existing** secret (`demo-b`) | 200 | `update` on an existing key writes a new version. A job could replace another app's credentials |
| List secret names, ACL administration | 403 | Not granted |

So the inherited policy couldn't create new secrets. It could, however, read and overwrite every existing secret in the mount, belonging to any application. That is a confidentiality problem (other apps' credentials are readable) and an integrity problem (a compromised or buggy job could rotate or poison them). The demo-a job needs neither.

### CLI path vs API/policy path

KV v2 stores secret data under `<mount>/data/<name>` and metadata under `<mount>/metadata/<name>`. The `vault kv` CLI hides this: `vault kv get -mount=secret demo-a` sends `GET /v1/secret/data/demo-a`, which the check output shows (`URL: GET /v1/secret/data/demo-a`). Policies match the real API path. A policy written on `secret/demo-a` therefore matches nothing for a KV v2 read, and the comparison script shows that request is denied with 403. The policy must name `secret/data/demo-a`.

## Setup

Requirements: Linux, `curl`, `jq`, and the Vault binary on `PATH`. I used the official `linux_amd64` zip from releases.hashicorp.com, SHA256-verified against `SHA256SUMS`. You can also put the binary at `bin/vault` in this folder.

```bash
bash scripts/verify-demo-a-reader.sh   # exit 0 only if every check passes
bash scripts/inherited-demo.sh         # optional comparison, does not assert
```

Each script starts its own fresh in-memory `vault server -dev` on the default `127.0.0.1:8200`. It refuses to run if something is already listening there, and stops the server on exit, so every run starts from an empty state with demo-a and demo-b absent. The script then:

1. **Root (setup only):** checks that `secret/` is `type=kv` with `options.version=2` via `vault secrets list -detailed`. Installs `demo-a-reader` and a disposable `assessment-existing` policy, and confirms `assessment-new` is absent. Creates the job token with exactly `vault token create -policy=demo-a-reader -no-default-policy`, and checks that `policies` and `token_policies` are `["demo-a-reader"]` and `identity_policies` is empty. Only policy names are printed.
2. **Restricted token:** tries to create demo-a and demo-b while both are absent (denial required).
3. **Root:** seeds both secrets with dummy values.
4. **Restricted token:** reads demo-a (success required). Reads demo-b, and writes to demo-a and demo-b now that they exist, which tests `update` (denial required).
5. **Restricted token:** tries to list ACL policies, read `assessment-existing`, create `assessment-new`, update `assessment-existing`, and delete `assessment-existing`, all with valid HCL (denial required).
6. **Root (inspection only):** confirms nothing changed. Both secrets are still at version 1, `assessment-existing` is unchanged, and `assessment-new` doesn't exist.

Every KV operation is checked twice, once with the `vault kv` CLI and once with a direct HTTP request using the `X-Vault-Token` header. ACL operations are likewise checked through HTTP and `vault policy`.

## How the script decides pass/fail

- A required denial passes **only** if the response is an authorization failure: HTTP 403 whose body contains `permission denied`, or for the CLI, a non-zero exit with `Code: 403` and `permission denied`.
- A 2xx response is reported as `UNEXPECTED SUCCESS` and fails the run.
- Any other error (400 malformed request, 404, connection refused) is reported as "not an authorization denial" and also fails the run.
- The permitted read must return HTTP 200 and the expected dummy value. The value is compared in the script and printed as `<redacted dummy>`.

## Token and secret handling

- `VAULT_TOKEN` is set explicitly on every CLI call (`VAULT_TOKEN=$ROOT_TOKEN vault ...` or `VAULT_TOKEN=$RESTRICTED_TOKEN vault ...`), so a cached login can't run a check by accident.
- The dev root token is random per run. The server is started with `-dev-no-store-token` so nothing is written to `~/.vault-token`. Both tokens exist only in shell variables, and the server log and token response sit in a `0700` temp directory that is deleted on exit.
- Neither token is ever printed. The evidence files were checked for token patterns (`hvs.`, `client_token`, `accessor`) and contain none. All secret values are dummies.

## Limitations of the disposable environment

- Dev mode runs unsealed, in memory, over plain HTTP, with a root token and no audit device. That's fine for testing an access decision and nothing else. All data disappears when the server stops.
- The check uses a token created directly by root. In a real deployment the job would authenticate some other way (e.g. AppRole, JWT/OIDC from CI, or Kubernetes auth), and other policies could be attached through identity groups. Those could widen access and weren't tested.
- The token was created with `-no-default-policy` to isolate the test. A real job token would usually carry `default`, which allows self-inspection (`token lookup-self`, `renew-self`) but no secret access.
- The policy allows reading older versions of demo-a (`?version=N`). The assessment explicitly accepts this. Blocking it would need a different design, because KV v2 serves versions on the same `data/` path.
- Only Vault 2.2.2 open-source dev mode was tested. Enterprise features (namespaces, Sentinel/EGP/RGP) are out of scope.

## Tested versions

Vault v2.2.2 (`c56e7e670bd8c79104c27b6c10138226538a6db2`), curl 7.81.0, jq 1.6, Ubuntu 22.04.5 (WSL2).
