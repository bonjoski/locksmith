# Locksmith 🔐

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bonjoski/locksmith/badge)](https://scorecard.dev/viewer/?uri=github.com/bonjoski/locksmith)
[![Go Report Card](https://goreportcard.com/badge/github.com/bonjoski/locksmith)](https://goreportcard.com/report/github.com/bonjoski/locksmith)
[![CI](https://github.com/bonjoski/locksmith/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/locksmith/actions/workflows/ci.yml)
[![Check](https://github.com/bonjoski/locksmith/actions/workflows/check.yml/badge.svg)](https://github.com/bonjoski/locksmith/actions/workflows/check.yml)
[![Homebrew](https://img.shields.io/github/v/release/bonjoski/locksmith?label=homebrew&color=orange)](https://github.com/bonjoski/locksmith)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![OpenSSF Best Practices](https://bestpractices.coreinfrastructure.org/projects/12451/badge)](https://bestpractices.coreinfrastructure.org/projects/12451)
[![GitHub release](https://img.shields.io/github/v/release/bonjoski/locksmith)](https://github.com/bonjoski/locksmith/releases)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-blue)](https://github.com/bonjoski/locksmith)
[![Summon Provider](https://img.shields.io/badge/Integration-Summon-005571.svg)](https://cyberark.github.io/summon)

**Locksmith** is a secure, biometric-protected keychain vault for macOS, Windows, and Linux. It allows you to store keys, tokens, and passwords in the native system keychain, requiring biometric authentication (Touch ID on macOS, Windows Hello on Windows, Polkit/Secret Service on Linux) for access.

## Features

- **Biometric Security**: Leverages macOS `LocalAuthentication`, **Windows Hello**, and **Linux Polkit** for biometric and interactive protection.
- **Desktop Cockpit**: Native Tauri + Svelte desktop control plane for real-time ephemeral lease monitoring, secret inspection, audit logs, and rotation management.
- **MCP Server**: Built-in support for the **Model Context Protocol**, allowing AI agents (like Claude or Cursor) to securely access secrets via biometric gates.
- **Keychain Integration**: Stores secrets in the secure macOS Keychain Services, **Windows Credential Manager**, and the **Linux Secret Service DBus**.
- **Binary Whitelisting**: Restricts secret access to cryptographically verified or path-authorized binaries to prevent unauthorized exfiltration.
- **Disk Caching**: Optional encrypted disk cache for fast re-access with configurable TTL.
- **CLI & Library**: Use it as a standalone command-line tool or import it as a Go package.
- **Auto-Provisioning**: Built-in `Makefile` that automatically installs its own security and quality tools.

## Installation

### Homebrew (macOS)
The **preferred method** for installing Locksmith on macOS via the unified [`bonjoski/tap`](https://github.com/bonjoski/homebrew-tap) (legacy mirror: `bonjoski/locksmith`). This packages the core CLI (`locksmith`), Summon provider (`summon-locksmith`), Git credential helper (`git-credential-locksmith`), and the Desktop Cockpit GUI (`locksmith-cockpit`):

```bash
brew tap bonjoski/tap
brew install bonjoski/tap/locksmith
```

#### Troubleshooting `Permission denied (publickey)`
If you encounter a `publickey` error despite the repository being public, your local Git config is likely forcing SSH for all GitHub connections. You can bypass this for just this command without changing your global configuration:
```bash
GIT_CONFIG_GLOBAL=/dev/null brew tap bonjoski/tap
```

### ⚡ Start Here (<60 Seconds)

1. **Install signed binaries:** `brew install bonjoski/tap/locksmith` (verify provenance with `locksmith version --json`).
2. **Audit your workstation & enclave (read-only, zero Touch ID prompts):** `locksmith doctor` (or `locksmith doctor --json`).
3. **Preview & migrate a plaintext `.env` safely:** `locksmith migrate .env --dry-run`, then `locksmith migrate .env` (retains `.env` by default so you can verify with `locksmith exists <KEY>`, `locksmith list --details`, or `locksmith env`; pass `--shred` for read-back value-verified removal).
4. **Run commands with zero plaintext secrets on disk:** `locksmith slice -- <your-cmd>` (FD-3 memory slice, zero env vars) or `locksmith run -- <your-cmd>` (ephemeral env injection). See [**`docs/use-cases/README.md`**](docs/use-cases/README.md) for full end-to-end recipes.

---

## 💡 Core Use Cases & Recipes

Every primary developer use case is backed by dedicated, copy-pasteable recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **Touch ID Secrets Checkout** | Retrieve hardware-protected secrets into RAM with Touch ID:<br/>`locksmith get OPENAI_API_KEY` | [Guide](docs/use-cases/01-touch-id-secret-checkout.md) |
| **Zero-Exposure Opaque Agent Leases (`UB-MCP-v1`)** | Mint single-use opaque `lease_id` handles over MCP (`locksmith_checkout_lease`) with zero raw secret bytes in LLM context, redeemed via `FD=3` memory slice by `airlock_exec`/`aegisbox_exec` (`locksmith_get_secret` blocked by default with `exit_code: 40`):<br/>`locksmith mcp` (opt-in raw only via `--allow-raw-agent-secrets`) | [Guide](docs/use-cases/02-mcp-secret-injection.md) |
| **Zero-Plaintext MCP Injection** | Serve credentials to Claude Code / Cursor over local MCP with auto-expiring leases:<br/>`locksmith mcp` (in `claude_desktop_config.json`) | [Guide](docs/use-cases/02-mcp-secret-injection.md) |
| **Ephemeral Subshell Injection** | Launch an interactive subshell with in-memory secrets and auto-scrub:<br/>`locksmith env --ttl 300s -- zsh` | [Guide](docs/use-cases/03-ephemeral-subshell-injection.md) |
| **Sovereign Local SPIFFE CA** | Issue short-lived mTLS X.509 SVID certificates for local microservices:<br/>`locksmith ca issue --spiffe-id spiffe://local.dev/workload/api` | [Guide](docs/use-cases/04-spiffe-svid-issuance.md) |
| **60-Second Plaintext `.env` Migration (UB-CLI-v2)** | Preview keys/paths with zero writes (`--dry-run --json`), import `.env` into Touch ID keychain in one amortized batch, verify exact read-back value equality, harden `.gitignore`, and optionally zero-overwrite shred `.env` (`--shred=false` default; rejects symlinks fail-closed):<br/>`locksmith migrate .env --dry-run` / `locksmith migrate .env` (`--why` / `--json` / `--shred` / `--keep-source`) | [Guide](docs/use-cases/05-migrate-plaintext-env.md) |
| **Headless Lease TTL & Resident Daemon Lifecycle** | Non-interactively inspect active 300s biometric lease TTL, revoke leases, check daemon health, or clean up verified stale `0600` sockets (`0` Touch ID prompts):<br/>`locksmith step-up --status --json` / `locksmith step-up --revoke` / `locksmith daemon status\|health\|stop\|gc` | [Guide](docs/use-cases/05-migrate-plaintext-env.md) |
| **Workstation Credential Plugins (All 6 Helpers)** | Replace `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.git-credentials`, commit signing, and plaintext `~/.ssh` keys with Touch ID & peer-attested `0600` socket helpers (`agent status\|health\|env\|gc`):<br/>`locksmith aws-creds <profile>` / `locksmith docker-cred` / `locksmith kube-token <cluster>` / `locksmith agent env` | [Guide](docs/use-cases/07-workstation-credential-plugins.md) |
| **Workstation SSH Enclave Custody, Cloud Plugins & Itemized Doctor** | Run peer-attested `0600` SSH agent + Secure Enclave P-256 keys (or opt-in OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` keys over `mlkem768x25519-sha256` KEX via `x/crypto >= v0.62.0`), shred plaintext `~/.ssh` keys, and run itemized workstation/enclave/entitlement/socket diagnostics with zero raw secret output:<br/>`locksmith agent start` / `locksmith agent keygen <name> --type mldsa44-ed25519` / `locksmith agent migrate <name> <key> --shred` / `locksmith doctor --json` | [Guide](docs/use-cases/workstation-ssh-and-cloud-custody.md) |
| **Zero-Disk Docker BuildKit Secret Injection (`locksmith docker-build`)** | Lease credentials from your amortized 300s biometric session into ephemeral BuildKit `--mount=type=secret` mounts with zero `.env` files, zero `--build-arg` smuggling, and immediate memory scrubbing:<br/>`locksmith docker-build --secret npm_token=ci/npm/token -- -t app:v1 .` | [Guide](docs/use-cases/buildkit-ephemeral-secrets.md) |
| **CNSA 2.0 `ML-DSA-87` Sovereign CA & Composite Attestation** | Issue native Go `1.27` FIPS 204 `ML-DSA-87` + `ECDSA P-384` dual-root CAs and SPIFFE SVIDs, wrap Secure Enclave P-256 assertions in `ML-DSA-87`, and sign amortized per-session `ML-DSA-87` DSSE receipts:<br/>`locksmith ca init && locksmith ca issue --spiffe spiffe://bonjoski.local/agent/w1 --ttl 15m` | [Guide](docs/use-cases/cnsa2-mldsa87-ca-and-dpop.md) |

---

## Library Usage (Go Module) & Building from Source

Locksmith ships one fully functional release profile. Official release binaries include full secret lifecycle functionality (read, write, delete, rotate).

The `locksmith_admin` build tag is an internal compile-time mechanism used in source builds and tests. It is not a separate product edition.

> [!WARNING]
> While Locksmith can be used as a Go module, the **Homebrew CLI** is the recommended way to interact with the vault on macOS. 
> Using it as a library requires your host application to have specific signing entitlements to access the macOS Keychain, which can lead to `Permission Denied` errors if not handled correctly.

When importing as a Go module, your build profile determines which compile-time guarded methods are included.

### macOS Prerequisites
- macOS 13+ (Apple Silicon or T2 Intel) with Touch ID or Apple Watch support.
- Go v1.27.5+ (when building from source).
- Xcode Command Line Tools (`xcode-select --install`).
- An Apple Developer ID or Apple Development certificate with Hardened Runtime (`flags=0x10000(runtime)`) is recommended for persistent login Keychain + `LocalAuthentication` trust (`brew install bonjoski/tap/locksmith` ships pre-signed); ad-hoc signing (`-`) is supported for local development. Standalone CLI binaries must not embed restricted `keychain-access-groups` entitlements without an embedded `.provisionprofile`.

### Windows Prerequisites
- Windows 10/11 with Windows Hello support.
- Go 1.27.5.5+.

### Build from Source
```bash
git clone https://github.com/bonjoski/locksmith.git
cd locksmith
make build
make sign
# Binaries are now located in bin/
```

---

## Usage

### Locksmith Cockpit (Desktop GUI)

Locksmith Cockpit is the native desktop control plane for inspecting your biometric vault, monitoring ephemeral credential leases, and reviewing security audits in real-time. Built with Tauri and Svelte, it runs as a lightweight, memory-safe resident application with native macOS menu bar / tray integration.

#### Launching the Cockpit

Once installed via Homebrew (`brew install bonjoski/tap/locksmith`), you can launch the Cockpit directly from your terminal:

```bash
# Launch Cockpit attached in foreground
locksmith cockpit

# Or launch detached in the background
locksmith cockpit -d

# Direct executable launcher
locksmith-cockpit
```

#### Key Capabilities

- **Ephemeral Lease Monitor**: Live visual tracking of active resident daemon leases. View which agentic runtimes (Aegisbox, Airlock, Claude, Cursor) have checked out temporary credentials, remaining TTL countdowns, calling process PIDs, and instantly revoke individual leases on demand.
- **Vault Dashboard**: Interactive overview of stored keys, token types, expiry statuses, and configured auto-rotation profiles without exposing secrets in plaintext.
- **Security Audit Log**: Stream of security events including biometric touch prompts, hardware-bound keychain operations, binary whitelisting verifications, and rotation outcomes.
- **Auto-Rotation Policies**: Visual inspection of secret rotation schedules and rules (GitHub PATs, GitLab OAuth refresh tokens, AWS credentials).
- **Resident System Tray**: Persistent tray icon in the macOS menu bar for rapid access, status indications, and seamless background execution.

#### Building & Developing Cockpit from Source

To run or develop Cockpit locally from the repository:

```bash
# Launch Cockpit desktop app
make cockpit

# Run Cockpit with live hot-reloading for UI development
make cockpit-dev

# Run Cockpit test suite and UI validation
make cockpit-test

# Compile the standalone production release binary
make cockpit-build
```

### Storing a Secret
```bash
bin/locksmith add my-service my-password
```

To support rotator auto-loading, you can store secret context metadata:

```bash
bin/locksmith add github/token my-token \
  --type oauth_token \
  --owner-app github \
  --source-url https://rotation.example.internal/github
```

Rotation uses in-process Go rotators, not shell scripts.

### GitLab OAuth Auto-Rotation (Refresh Token Flow)

For `glab` OAuth tokens, Locksmith can rotate the access token automatically when it has expired.

How it works:
- Store access token as `oauth_token` (for example: `gitlab/glab/token`).
- Store refresh token separately (for example: `gitlab/glab/oauth2_refresh_token`).
- Configure a rotation rule using `gitlab-oauth-refresh` and pass client/refresh metadata.
- On `locksmith get gitlab/glab/token`, if the token is expired and a matching rule exists, Locksmith refreshes it and returns the new token.

Example rule:

```yaml
rotation:
  - secret: "gitlab/glab/token"
    rotator: "gitlab-oauth-refresh"
    secret_type: "oauth_token"
    owner_application: "gitlab"
    source_url: "https://gitlab.com/oauth/token"
    metadata:
      gitlab_refresh_token: "locksmith://gitlab/glab/oauth2_refresh_token"
      # Optional for providers requiring confidential client auth:
      # gitlab_client_id: "locksmith://gitlab/glab/client_id"
      # gitlab_client_secret: "locksmith://gitlab/glab/client_secret"
    ttl: "1h"
```

Example secret setup for that rule:

```bash
# Access token used by locksmith exec glab -- ...
bin/locksmith add gitlab/glab/token "<access-token>" \
  --type oauth_token \
  --owner-app gitlab \
  --source-url https://gitlab.com/oauth/token

# Refresh token used by the rotator
bin/locksmith add gitlab/glab/oauth2_refresh_token "<refresh-token>" \
  --type oauth_token \
  --owner-app gitlab

# Optional OAuth app credentials (only if your provider setup requires them)
# bin/locksmith add gitlab/glab/client_id "<client-id>" --type token --owner-app gitlab
# bin/locksmith add gitlab/glab/client_secret "<client-secret>" --type token --owner-app gitlab
```

Notes:
- Automatic rotation on `get` applies to expired `oauth_token` secrets with a matching rotation rule.
- In non-admin compile profiles, rotation APIs are unavailable and Locksmith returns the stored value without auto-rotation.

### Retrieving a Secret
```bash
bin/locksmith get my-service
```

### Listing Keys
```bash
bin/locksmith list
```

### Running Commands with Environment Injection (`run`)
Execute any command with biometric-protected secrets injected directly into its environment. Secrets can be specified as environment variables or in an env file (`--env-file`):

Environment syntax supported by `run`:
- `LOCKSMITH_SECRET_<ENV_NAME>=<secret_key>` maps a secret key to an env var name.
- `<ENV_NAME>=locksmith://<secret_key>` resolves a secret URI into that env var.

* **Using `LOCKSMITH_SECRET_` prefix**:
  ```bash
  LOCKSMITH_SECRET_DATABASE_URL=db/password bin/locksmith run -- npm run dev
  ```
  This will fetch the secret for `db/password` and inject it as `DATABASE_URL` for the child process.

* **Using `locksmith://` scheme**:
  ```bash
  DATABASE_URL=locksmith://db/password bin/locksmith run -- npm run dev
  ```

* **Using an environment file**:
  Given a `.env` file:
  ```env
  DATABASE_URL=locksmith://db/password
  STRIPE_KEY=locksmith://stripe/api_key
  ```
  Run with:
  ```bash
  bin/locksmith run --env-file .env -- npm run dev
  ```

### Running CLI Integrations with Vault-Backed Tokens (`exec`)
Use the `exec` subcommand for common CLI integrations where token env vars should always come from Locksmith.

Security posture: Locksmith treats plaintext token storage in third-party config files as a downgrade. The recommended workflow is vault-only tokens with runtime injection (`locksmith exec`), not writing tokens to `gh`/`glab` config files.

Built-in integrations:
- `acli`: injects `ATLASSIAN_API_TOKEN` from `locksmith://atlassian/acli/token`
- `gh`: injects `GH_TOKEN` from `locksmith://github/gh/token`
- `glab`: injects `GITLAB_TOKEN` from `locksmith://gitlab/glab/token`

Examples:
```bash
# One-time setup (store tokens in vault)
bin/locksmith add atlassian/acli/token "<token>" --type oauth_token --owner-app atlassian
bin/locksmith add github/gh/token "<token>" --type token --owner-app github
bin/locksmith add gitlab/glab/token "<token>" --type token --owner-app gitlab

# Atlassian CLI
bin/locksmith exec acli -- auth status

# Run CLIs with tokens injected at runtime
bin/locksmith exec gh -- pr list
bin/locksmith exec glab -- auth status
```

You can override built-ins or define additional profiles in `~/.locksmith/config.yml`:
```yaml
integrations:
  acli:
    command: acli
    env:
      ATLASSIAN_API_TOKEN: locksmith://atlassian/acli/token
  gh:
    command: gh
    env:
      GH_TOKEN: locksmith://github/gh/token
  glab:
    command: glab
    env:
      GITLAB_TOKEN: locksmith://gitlab/glab/token
```

Because tokens are read from the vault at process start, any token rotated by Locksmith is picked up automatically on the next command execution.

### Integration Hardening and Migration (`integrations doctor` / `integrations migrate` / `integrations scrub`)
If integration config files contain historical plaintext credentials, Locksmith can detect, migrate, and remove them.

Examples:
```bash
# Scan for plaintext token fields
bin/locksmith integrations doctor all

# Scan default targets plus custom files/directories (repeat --path as needed)
bin/locksmith integrations doctor ai --path ~/work/project/.env --path ~/work/project/.cursor

# Import discovered plaintext integration secrets into Locksmith, then scrub them
bin/locksmith integrations migrate all

# Remove known plaintext token fields
bin/locksmith integrations scrub all

# Show optional shell aliases for Locksmith-backed exec profiles
bin/locksmith integrations aliases all

# Choose shell-specific alias output format
bin/locksmith integrations aliases all --shell powershell
```

Supported targets:
- `ai` (doctor/scrub)
- `acli`
- `gh`
- `glab`
- `all`

`doctor` reports file paths and key paths for detected plaintext token fields.
`migrate` imports known fields into Locksmith first and only then runs scrub, blocking scrub if required Locksmith keys are still missing.
`scrub` removes known token keys from supported config files and leaves the vault-only `exec` flow as the token source of truth.
`aliases` supports `--shell auto|bash|zsh|fish|powershell|cmd` (`auto` defaults to PowerShell on Windows and bash elsewhere).

#### `integrations migrate` output reference

Successful migration + scrub example:
```text
$ bin/locksmith integrations migrate all
Integration migration report:
- acli: stored 1 secret(s)
  * atlassian/acli/token
- gh: stored 1 secret(s)
  * github/gh/token
- glab: stored 2 secret(s)
  * gitlab/glab/token
  * gitlab/glab/oauth2_refresh_token

Removed 3 plaintext token field(s) across 2 file(s).
- [gh] /Users/alice/.config/gh/hosts.yml (github.com.oauth_token)
- [glab] /Users/alice/Library/Application Support/glab-cli/config.yml (line 12 (token))
- [glab] /Users/alice/Library/Application Support/glab-cli/config.yml (line 13 (oauth2_refresh_token))

Suggested aliases (optional, shell-aware):
- alias acli='locksmith exec acli --'
- alias gh='locksmith exec gh --'
- alias glab='locksmith exec glab --'
```

Blocked scrub example (migration could not source all required values):
```text
$ bin/locksmith integrations migrate glab
Integration migration report:
- glab: stored 0 secret(s)
  * missing source value for gitlab/glab/token
  * missing source value for gitlab/glab/oauth2_refresh_token

Migration completed, but scrub is still blocked due to missing required Locksmith secret(s):
- glab token requires Locksmith key 'gitlab/glab/token' (import hint: bin/locksmith add gitlab/glab/token "$(glab auth token)" --type oauth_token --owner-app gitlab)

Error: migrate incomplete: missing required Locksmith secret(s)
```

When migration is blocked, add the missing key(s) shown in output, then rerun `integrations migrate`.

### GitHub App Rotation Quick Start

Use this pattern for GitHub token rotation to avoid long-lived PAT bootstrap credentials.

1. Create and install a GitHub App.
   - Organization Settings -> Developer settings -> GitHub Apps -> New GitHub App
   - Grant only minimum required permissions.
   - Install the app on required repositories.
2. Generate an app private key in GitHub App settings and store it securely.
3. Store app credentials directly in Locksmith:
```bash
bin/locksmith add github/app/clientid "Iv1.xxxxx" --type token --owner-app github
bin/locksmith add github/app/installation-id "987654" --type token --owner-app github
bin/locksmith add github/app/private-key "$(cat /secure/path/github-app-private-key.pem)" --type token --owner-app github
```

4. Add a rotation rule:
```yaml
rotation:
  - secret: "github/*"
    rotator: "github-app-installation-token"
    secret_type: "token"
    owner_application: "github"
    source_url: "https://api.github.com/app/installations/<installation_id>/access_tokens"
    metadata:
      github_app_client_id: "locksmith://github/app/clientid"
      # Optional: explicit installation id. If omitted, Locksmith discovers it via /app/installations.
      github_installation_id: "locksmith://github/app/installation-id"
      # Optional when app has multiple installations:
      # github_installation_account: "bonjoski"
      github_app_private_key: "locksmith://github/app/private-key"
    ttl: "24h"
```

5. Store token secrets with selector context so matching is deterministic:
```bash
bin/locksmith add github/ci-token placeholder \
  --type token \
  --owner-app github \
  --source-url https://api.github.com/app/installations/987654/access_tokens
```

6. Rotate without exporting GitHub App credentials to shell env:
```bash
bin/locksmith rotate github/ci-token
```

#### GitHub App Troubleshooting
- `401 Unauthorized` or `403 Forbidden` during rotation:
  - Verify app client ID and installation ID are from the same app.
  - Confirm the app is installed on the target repository/organization.
  - Check app permissions match token usage.
- Multiple installations found error:
  - Set `metadata.github_installation_id` explicitly, or
  - Set `metadata.github_installation_account` to the org/user login to select the right installation.
- Invalid private key or JWT signing errors:
  - Ensure `github/app/private-key` contains the full PEM (including BEGIN/END lines).
- Rule not matching your secret:
  - Confirm secret context matches rule selector (`--type token`, `--owner-app github`, correct `--source-url`).
- Missing metadata reference secret:
  - Confirm each `locksmith://...` key exists in your vault and is readable by Locksmith.

## AI & Model Context Protocol (MCP)

Locksmith includes a built-in MCP server that allows AI agents to securely interact with your keychain. All tool calls are protected by the same biometric gates as the CLI.

### Configuration

Add Locksmith to your `claude_desktop_config.json` or Cursor MCP settings:

```json
{
  "mcpServers": {
    "locksmith": {
      "command": "/absolute/path/to/locksmith/bin/locksmith",
      "args": ["mcp"]
    }
  }
}
```

### Supported Tools
- `locksmith_checkout_lease`: Mint an opaque, single-use ephemeral lease handle (`{lease_id, env_var, expires_at, delivery: "fd3_memory_slice"}`) bound to `(session_id, peer_uid)` for out-of-band `FD=3` injection inside `airlock_exec` / `aegisbox_exec`. **Never returns raw secret bytes to the LLM.**
- `locksmith_list_secrets`: List names of stored secrets.
- `locksmith_get_secret`: **Disabled by default for AI agents** (returns a `UB-MCP-v1` `LOCKSMITH_RAW_SECRET_BLOCKED` error with `exit_code: 40` and `self_heal` pointing to `locksmith_checkout_lease`). Pass `--allow-raw-agent-secrets` only for explicit human-supervised opt-in.

> [!IMPORTANT]
> Autonomous agents never receive plaintext credentials in MCP responses. Opaque `lease_id` handles expire in 60–300s, are bound to the caller's session and local OS UID, and are zeroized in daemon RAM immediately upon single-use redemption or expiration.

### Sovereign Certificate Authority (`locksmith ca`)

Locksmith includes a hardware-anchored local Certificate Authority (CA) to secure local loopback IPC and proxy connections without leaving open unencrypted HTTP ports.

```bash
# 1. Initialize Root CA and install into macOS System Trust Store
locksmith ca init --trust

# 2. Issue a trusted TLS server certificate for local daemons (Aegisbox, local proxies)
locksmith ca issue --domain 127.0.0.1 --domain localhost

# 3. Issue a client certificate for agent mutual TLS (mTLS)
locksmith ca issue --client --name agent-client

# 4. Inspect CA status and validity
locksmith ca status
```

### Summon Integration

Locksmith can be used as a [Summon](https://cyberark.github.io/summon) provider to inject biometric-protected secrets into processes:

#### Installation
```bash
make install-summon
```

#### Usage
Create a `secrets.yml` file:
```yaml
AWS_ACCESS_KEY_ID: !var aws/access-key
AWS_SECRET_ACCESS_KEY: !var aws/secret-key
DATABASE_PASSWORD: !var db/password
```

Run your command with Summon:
```bash
summon --provider locksmith -f secrets.yml <command>
```

**Examples:**
```bash
# Docker with biometric-protected secrets
summon --provider locksmith -f secrets.yml docker run --env-file @SUMMONENVFILE myapp

# Python script with AWS credentials
summon --provider locksmith -f secrets.yml python deploy.py

# Any command that reads environment variables
summon --provider locksmith -f secrets.yml env | grep AWS
```

This provides Touch ID authentication for your DevOps workflows, ensuring secrets are never exposed in plaintext.

### SSH & GPG Agent

Locksmith can act as a secure, biometric-protected SSH Agent and GPG Pinentry program to safeguard developer keys and passphrases.

#### SSH Agent
- Start the agent:
  ```bash
  bin/locksmith agent start [--log-format json|text] [--log-level debug|info|warn|error]
  ```
  (`locksmith daemon`, `locksmith agent`, and `locksmith mcp` support `--log-format=json|text` and `--log-level=debug|info|warn|error` strictly on `stderr`, defaulting to `json`/`info`.)
- Set your shell environment:
  ```bash
  export SSH_AUTH_SOCK=~/.locksmith/ssh-agent.sock
  ```
  Add this export to `~/.zshrc` or `~/.bashrc` for persistence.
- Load a key into Locksmith:
  ```bash
  bin/locksmith agent add id_ed25519 ~/.ssh/id_ed25519
  ```
- Use SSH/Git normally:
  ```bash
  ssh -T git@github.com
  git fetch
  ```
  Auth and signature operations will prompt for Touch ID/Windows Hello/Polkit.

#### GPG Pinentry Integration
- Store your GPG passphrase:
  ```bash
  bin/locksmith add gpg/passphrase "<your-passphrase>"
  ```
- Configure gpg-agent in `~/.gnupg/gpg-agent.conf`:
  ```text
  pinentry-program /absolute/path/to/locksmith/bin/pinentry-locksmith
  ```
- Set terminal environment for GPG:
  ```bash
  export GPG_TTY=$(tty)
  ```
  Add this export to `~/.zshrc` or `~/.bashrc` for persistence.
- Reload gpg-agent:
  ```bash
  gpgconf --kill gpg-agent
  ```
- Test Git signing:
  ```bash
  git commit -S -m "signed commit"
  ```
  Pinentry prompts are routed through Locksmith.

#### SSH/GPG Troubleshooting
- SSH auth still bypasses Locksmith:
  - Run `echo "$SSH_AUTH_SOCK"` and confirm it is `~/.locksmith/ssh-agent.sock`.
  - Ensure the agent is running: `bin/locksmith agent start`.
- GPG pinentry does not use Locksmith:
  - Verify `~/.gnupg/gpg-agent.conf` contains exactly:
    `pinentry-program /absolute/path/to/locksmith/bin/pinentry-locksmith`
  - Reload agent: `gpgconf --kill gpg-agent`.
- Terminal signing prompts fail:
  - Set terminal binding: `export GPG_TTY=$(tty)`.
  - Add it to your shell profile for persistence.

## Configuration

Locksmith supports optional configuration via `~/.locksmith/config.yml` for customizing expiration notifications:

```yaml
auth:
  require_biometrics: true  # Enforce Touch ID / Windows Hello
  prompt_message: "Authenticate to Locksmith secret '%s'" # Optional custom prompt 

notifications:
  expiring_threshold: 10d   # Warn when secrets expire within this duration
  method: stderr            # Options: stderr, macos, silent
  show_on_get: true         # Show warnings on 'get' command
  show_on_list: true        # Show status on 'list' command

access_control:
  allow_binaries:
    - "/usr/local/bin/allowed_app"
  deny_binaries:
    - "/usr/bin/forbidden_app"
```

### Expiration Notifications

Locksmith can warn you about expiring or expired secrets:

**Get command with warnings:**
```bash
$ locksmith get aws/key
Warning: Secret 'aws/key' expires in 2 days
AKIAIOSFODNN7EXAMPLE
```

**JSON output:**
```bash
$ locksmith get aws/key --json
{
  "key": "aws/key",
  "value": "AKIAIOSFODNN7EXAMPLE",
  "created_at": "2026-01-01T12:00:00Z",
  "expires_at": "2026-02-15T12:00:00Z",
  "expires_in": "48h0m0s",
  "is_expired": false,
  "is_expiring": true
}
```

**List command with status:**
```bash
$ locksmith list
KEY                            CREATED              EXPIRES              STATUS
------------------------------------------------------------------------------------
aws/access-key                 2026-01-01           2026-02-15           ⚠️  Expiring
db/password                    2026-01-15           2027-01-15           ✓  Valid
api/token                      2025-12-01           2026-01-01           ❌ Expired
```

**Configuration options:**
- `expiring_threshold`: Duration formats: `10d` (days), `2w` (weeks), `1mo` (months), `1y` (years), `24h` (hours)
- `method`: 
  - `stderr` (default): Print warnings to stderr
  - `macos`: Show macOS notification popup
  - `silent`: No notifications (useful for automation)

See [config.example.yml](config.example.yml) for a complete example.

Locksmith includes a comprehensive suite of quality and security checks.

```bash
# Run all quality and security checks
make check

# Run manual biometric regression tests (macOS)
make test-manual

# View all available commands
make help
```

## Security Features

Locksmith implements defense-in-depth security:

- **Hardware-backed security**: Biometric authentication is enforced by the macOS Secure Enclave and Windows TPM.
- **Biometric protection**: Touch ID/Face ID, Apple Watch, and Windows Hello required for sensitive operations.
- **Memory zeroing**: Secrets cleared from memory immediately after use
- **SLSA provenance**: Releases include cryptographic attestations
- **Continuous Fuzzing**: Daily fuzz testing of critical parsing logic
- **OpenSSF Scorecard**: Automated security assessment

### Verifying Releases

All releases include cryptographic attestations. Verify a binary:

```bash
gh attestation verify locksmith-darwin-arm64 --repo bonjoski/locksmith
```

See [RELEASING.md](docs/RELEASING.md) for details.

## License
Distributed under the [MIT License](LICENSE). See `LICENSE` for more information.

## Security
For security-related issues, please refer to our [Security Policy](SECURITY.md).

## AI Ready 🤖
This repository is optimized for AI-assisted development.
- **Guidelines**: See [.memory/guidelines.md](.memory/guidelines.md).
- **Architecture**: See [.memory/architecture.md](.memory/architecture.md) for Mermaid diagrams and data flow.
- **Tech Stack**: Details on libraries and platform bridges in [.memory/tech-stack.md](.memory/tech-stack.md).

---

## Policy Manifest (`PPMS v1`) & Delegated Validation (`EPVP v1`)

Inspect `locksmith`'s canonical JSON policy manifest ([`policy.manifest.json`](policy.manifest.json)) or validate policy blocks fail-closed over `stdin` (zero `argv` secret leakage, zero interactive prompts):

```bash
# Emit canonical PPMS v1 policy manifest JSON
locksmith policy manifest

# Validate an EPVP v1 policy envelope via stdin (exits 0 if valid, 1 if invalid)
echo '{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}' | locksmith policy validate --stdin
```

Set `BONJOSKI_POLICY_LOCKSMITH` to enforce an EPVP policy block fail-closed at startup across all operational subcommands, `daemon`, and `summon-locksmith` (exit `10` with redacted UB-CLI-v2 output, JSON with `--json`, on invalid or oversized `>64 KiB` policies; enforces `disallowed_secret_prefixes` centrally across vault/lease/rotation operations, `mcp_enabled`, `allowed_mcp_tools` [include `"checkout_lease"` when calling `locksmith_checkout_lease`; empty lists deny all], `max_lease_duration_minutes`, `cert_issuance_enabled`, `max_cert_ttl_hours`, and `allowed_spiffe_id_patterns` [trailing `/*` only] across `ca issue`, `ca container-export`, and `ca serve-spiffe`; `help`, `version`, `doctor`, and `policy manifest|validate` remain exempt).
