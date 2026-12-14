# 🔐 Locksmith: Technical Specification Documentation (v2)

**Overview:** Locksmith is a secure, cross-platform, biometric-protected keychain vault designed to manage sensitive credentials (keys, tokens, passwords). It ensures that secrets are never exposed in plaintext and access requires hardware-backed authentication, making it suitable for modern DevOps and AI-assisted workflows.

**Release Model:** Locksmith ships as one fully functional release profile. Build tags in this repository (including `locksmith_admin`) are internal compile-time controls, not separate product editions.

---

## 1. Overall Architecture and Module Relationships

The architecture follows a layered approach, separating the user interface (CLI), the core business logic, and the platform-specific secure storage mechanisms.

### ⚡️ Architectural Diagram (Component Interaction)

```mermaid
graph TD
    subgraph "Clients"
        Git["Git / SSH Client"]
        GPG["GPG / git commit"]
    end

    subgraph "Interface Layer (cmd/)"
        CLI["locksmith cmd"]
        Summon["summon-locksmith"]
        Agent["locksmith agent (SSH)"]
        Pinentry["locksmith pinentry (GPG)"]
    end
    
    subgraph "Core Logic (pkg/locksmith)"
        LS["Locksmith Controller"]
        Cache["Disk Cache (AES-GCM)"]
        Model["Secret/Metadata Models"]
    end
    
    subgraph "Native Bridge (pkg/native)"
        Bridge["Platform Bridge Interface"]
        Darwin["macOS Keychain + LocalAuth"]
        Windows["Windows Credential Manager + Hello"]
        Linux["Linux Secret Service + Polkit"]
    end
    
    Git -->|UNIX Socket| Agent
    GPG -->|Assuan Protocol| Pinentry
    CLI --> LS
    Summon --> LS
    Agent --> LS
    Pinentry --> LS
    LS --> Cache
    LS --> Model
    LS --> Bridge
    Bridge --> Darwin
    Bridge --> Windows
    Bridge --> Linux
    Cache -.->|Encrypted files| Disk["~/.locksmith/cache/"]
```

### 🌐 Module Relationships

*   **`cmd/` (Interface Layer):** Contains the CLI entry points (`root.go`) for direct user interaction (`locksmith`, `summon-locksmith`).
*   **`pkg/locksmith` (Core Logic):** This is the main public API and controller. It orchestrates the flow by interacting with the `Cache` and abstracting the backend calls through the `Backend` interface.
    *   **`Cache`**: Manages fast, temporary access to keys using encrypted disk storage (AES-256-GCM).
    *   **`Backend`**: Defines the methods (`Set`, `Get`, `Delete`, `List`) required for secure, platform-native storage. This abstraction allows the core logic to be platform-agnostic.
    *   **`Models`**: Contains all data structures, including `Secret`, `SecretMetadata`, and logic for determining expiration status.
*   **`pkg/native` (Platform Bridge):** Implementations for `Backend` that interface directly with OS services:
    *   `masterkey_darwin.go`: macOS Keychain integration.
    *   `masterkey_windows.go`: Windows Credential Manager integration.
    *   `masterkey_linux.go`: Linux Secret Service (DBus/Polkit) integration.

### 🛡️ Security Boundaries and Data Flow

**Data Flow: Retrieving a Secret (`l.getSecret(key)`):**

1.  **Check Cache (Fast Path):** `Locksmith` first checks the in-memory-mapped cache. If the secret is found and not expired, it's returned immediately (high performance).
2.  **Keychain Fallback (Secure Path):** If cache misses or is expired, `Locksmith` calls the `Backend.Get()`.
    *   The `Options` dictates whether biometric authentication is mandatory (`RequireBiometrics`).
    *   The `DefaultBackend` translates this request to the platform-specific bridge (`pkg/native`).
    *   The native bridge triggers the OS-level biometric prompt (Touch ID, Windows Hello, etc.).
3.  **Persistence & Zeroing:** Upon successful retrieval, the secret is loaded into the `Secret` struct, and a copy is returned. The `Secret.Zero()` function ensures the sensitive data buffer is zeroed out of memory immediately after the operation to prevent memory scraping. The data is then re-cached.

---

## 2. APIs and Endpoints

### A. CLI Endpoints (Internal API Gateway)

| Endpoint | Method | Description | Inputs | Outputs | Security |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `locksmith add <key> <secret>` | `POST` | Stores a new secret key/token. | `<key>` (Secret Identifier), `<secret>` (Secret value). | Success status (default expiration: 30 days). | Requires Biometrics (configurable). |
| `locksmith get <key>` | `GET` | Retrieves a secret value. | `<key>`. | Raw secret value (bytes). Prints expiration warnings to `stderr`. | Requires Biometrics. |
| `locksmith list` | `GET` | Lists all stored secret keys and their metadata. | None. | Table format listing key, creation date, expiration date, and status (Valid/Expiring/Expired). | May require Biometrics (for enumeration). |
| `locksmith delete <key>` | `DELETE` | Deletes a secret key entirely. | `<key>`. | Success status. | Requires Biometrics. |
| `locksmith run [--env-file <path>] [--] <command> [args...]` | `CLI/Tool` | Execute a command with secrets injected into its environment. | `<command>` (and its arguments), `--env-file` (optional path). | Process stdout/stderr and propagated exit code. | Requires Biometrics. |
| `locksmith exec <integration> -- <command-args...>` | `CLI/Tool` | Execute a supported integration with Locksmith-backed env injection. | `<integration>` (`gh`, `glab`, `acli`), command arguments. | Process stdout/stderr and propagated exit code. | Requires Biometrics for secret resolution. |
| `locksmith integrations doctor [integration\|all] [--path <file-or-dir>]...` | `CLI/Scanner` | Scan integration and AI config files for plaintext credentials. | Target (`ai`, `gh`, `glab`, `acli`, `all`), optional repeatable `--path`. | Summary and detailed findings (integration/file/key path). | Read-only scan. |
| `locksmith integrations scrub [integration\|all]` | `CLI/Hardening` | Remove known plaintext credential fields from supported integration config files. | Target (`gh`, `glab`, `acli`, `all`). | Removed findings list and updated files summary. | Blocks on missing required Locksmith keys to prevent lockout. |
| `locksmith integrations migrate [integration\|all]` | `CLI/Hardening` | Import known plaintext integration secrets into Locksmith, then scrub. | Target (`gh`, `glab`, `acli`, `all`). | Stored key report, missing-value report, scrub results. | Enforces scrub preflight safety checks. |
| `locksmith integrations aliases [integration\|all] [--shell <auto\|bash\|zsh\|fish\|powershell\|cmd>]` | `CLI/UX` | Show shell-aware alias/function suggestions for Locksmith-backed integration execution. | Target and optional `--shell` format. | Built-in alias/function suggestions per shell. | None. |
| `locksmith agent start` | `CLI/Daemon` | Starts the Locksmith SSH agent listening on a UNIX socket/pipe. | None. | Starts listener daemon and prints socket path. | None (serves connections). |
| `locksmith agent add <keyname> <path>` | `CLI/Tool` | Stores an SSH private key in Locksmith and indexes its public key. | `<keyname>`, `<path>` (path to private key). | Success status. | Requires Biometrics. |
| `locksmith pinentry` | `CLI/Tool` | Serves the GPG Assuan Pinentry protocol to unlock GPG secret keys. | Stdin (Assuan commands). | Stdout (passphrase response). | Requires Biometrics (for GETPIN). |
| `locksmith mcp` | `CLI/Tool` | Starts the Model Context Protocol server endpoint (used by AI agents). | None. | Listens on a local port, exposing specific secured tool endpoints. | Biometrics enforce access. |

### B. Go Library API (`*Locksmith`)

The core logic is exposed via the `Locksmith` struct methods.

| Method | Input Parameters | Output/Return Values | Description |
| :--- | :--- | :--- | :--- |
| `NewWithOptions(opts Options)` | `Options` struct (e.g., `RequireBiometrics`). | `(*Locksmith, error)` | Initializes the controller, derives the master key, and sets up the cache. |
| `Get(key string)` | `key` (string) - The secret identifier. | `([]byte, error)` | Retrieves the secret value after checking cache and performing secure fallback. |
| `ListWithMetadata()` | None. | `(map[string]*SecretMetadata, error)` | Retrieves metadata (creation/expiry dates) for all managed keys. |
| `Set(key, secret, ttl)` | `key`, `Secret` struct, `time.Duration`. | `error` | Writes a new secret, updating both the cache and the native keychain. |
| `Run(args, envFile)` | `args []string`, `envFile string` | `(int, error)` | Spawns a child process with resolved environment variables, forwarding signals and exit code. |
| `ResolveEnvironment(hostEnv, envFileVars)` | `hostEnv []string`, `envFileVars map[string]string` | `([]string, error)` | Parses and resolves environment variables using `locksmith://` and `LOCKSMITH_SECRET_` prefixes. |

### C. Input/Output Specifications

| Field | Type | Description | Example |
| :--- | :--- | :--- | :--- |
| **Key** | `string` | The unique, user-defined identifier for the secret. | `aws/access-key` |
| **Secret Value** | `[]byte` | The raw encrypted data/key. | `AKIAIOSFODNN7EXAMPLE` |
| **TTL/Expiry** | `time.Duration` | How long the secret should be retained. | `72h`, `30d` (30 days). |
| **Output (JSON)** | JSON Object | Standardized response for programmatic access. | `{"key": "...", "value": "...", "expires_in": "48h0m0s", ...}` |

---

## 3. Core Data Structures and Business Logic Flows

### 🧬 Core Data Structures

1.  **`Secret`** (`pkg/locksmith/models.go`):
    *   `Value`: `[]byte` (The actual credential data).
    *   `CreatedAt`: `time.Time` (Timestamp of creation).
    *   `ExpiresAt`: `time.Time` (Timestamp when the secret becomes invalid).
    *   **Critical Method**: `Zero()`: Explicitly overwrites the `Value` byte array to prevent memory exposure.
2.  **`SecretMetadata`** (`pkg/locksmith/models.go`):
    *   `CreatedAt`: `time.Time`
    *   `ExpiresAt`: `time.Time`
    *   Used for listing keys without retrieving the secret value.
3.  **`Options`** (`pkg/locksmith/locksmith.go`):
    *   `RequireBiometrics`: A boolean flag that dictates if the secure backend call must prompt the operating system for biometrics.
    *   `PromptMessage`: Allows customization of the security prompt shown to the user.

### ⚙️ Key Business Logic Flows

1.  **Expiration/Status Management**:
    *   `Secret.GetExpirationStatus()`: Calculates the status (`Valid`, `Expiring`, `Expired`) by comparing the current time against the `ExpiresAt` timestamp and an optional configurable `threshold` (e.g., `10d`).
    *   The CLI prominently displays these statuses in the list view, providing proactive warning for secrets approaching expiration.
2.  **Configuration Handling (`cmd/locksmith/cmd/root.go`):**
    *   The `PersistentPreRunE` function ensures that system configuration (`Config`) is loaded, and crucially, it initializes the `Locksmith` controller using the proper `Options`, making the system ready for execution before any command runs.
3.  **Authorization Gate (Biometrics)**:
    *   Implementation is delegated to the `Backend` interface. If `Options.RequireBiometrics` is `true`, the `Backend.Get()` call **will fail** without a successful OS-level biometric challenge handled by the native bridge.

### Integration Hardening and Migration

Locksmith includes first-class hardening workflows for third-party integration configs and common AI config locations.

1. **Doctor** (`locksmith integrations doctor`)
    * Scans known integration config paths and optional custom paths (`--path` can be repeated for files/directories).
    * Detects plaintext values for sensitive key names while ignoring `locksmith://` references.
2. **Scrub** (`locksmith integrations scrub`)
    * Removes known plaintext fields for supported integrations (`gh`, `glab`, `acli`).
    * AI target is scan-focused and not scrubbed automatically to avoid unsafe mutations across mixed file formats.
3. **Migrate** (`locksmith integrations migrate`)
    * Imports detected/known fields into Locksmith first.
    * Runs scrub only after preflight confirms required Locksmith keys are present.
4. **Aliases** (`locksmith integrations aliases`)
    * Generates shell-aware suggestions for `bash`, `zsh`, `fish`, `powershell`, and `cmd`.
    * `--shell auto` defaults to PowerShell on Windows and Bash elsewhere.

Platform behavior:
* One command surface across operating systems.
* Runtime path selection is platform-aware (darwin/linux/windows defaults), plus optional user-provided custom scan paths.

### OAuth Rotation Behavior (Automatic on Expiry)

Locksmith supports automatic OAuth token rotation on retrieval for expired OAuth secrets:

* Trigger point: `get` operations on secrets marked `secret_type: oauth_token`.
* Preconditions:
    * Secret is expired.
    * A matching rotation rule exists for the key.
* Behavior:
    * Locksmith invokes configured in-process rotator.
    * On success, writes rotated secret back with renewed expiration and returns the new value.
    * In non-admin compile profiles where rotation APIs are unavailable, Locksmith returns the stored value without attempting rotation.

GitLab-specific OAuth refresh support:

* Rotator ID: `gitlab-oauth-refresh`
* Expected selector context:
    * `owner_application: gitlab`
    * `secret_type: oauth_token`
* Metadata:
    * `gitlab_client_id`
    * `gitlab_client_secret`
    * `gitlab_refresh_token`
* Endpoint resolution:
    * `source_url` can be full `/oauth/token` endpoint or a GitLab base URL.

---

## 4. Setup and Usage Guidelines

### 🛠️ Setup Guide

#### Prerequisite Tools
* **Go:** Version 1.25.4 (Recommended).
* **Platform:** macOS, Windows, or Linux.
* **macOS:** Xcode Command Line Tools (`xcode-select --install`) and an Apple Developer ID (Recommended).

#### Installation Methods (Recommended)

1.  **Homebrew (macOS - Preferred):**
    ```bash
    brew tap bonjoski/tap
    brew install bonjoski/tap/locksmith
    ```
2.  **Building from Source:**
    ```bash
    git clone https://github.com/bonjoski/locksmith.git
    cd locksmith
    make build  # Compiles all necessary platform binaries
    make sign   # Signs the binary for secure distribution
    ```

#### Configuration (`~/.locksmith/config.yml`)
Saves configuration details, primarily for fine-tuning security behavior:

```yaml
auth:
  require_biometrics: true  # Forces biometrics on all operations
  prompt_message: "Authenticate to access Locksmith secret '%s'" # Custom prompt
notifications:
    expiring_threshold: 10d   # Warning given 10 days before expiration
  method: macos              # Display using OS native notification
  show_on_get: true
```

### 🚀 Usage Guidelines

#### Basic CLI Usage
| Action | Command | Notes |
| :--- | :--- | :--- |
| **Store Secret** | `locksmith add my-service my-password` | Sets the name and value with a default 30-day expiry. |
| **Retrieve Secret** | `locksmith get my-service` | Prompts for biometrics. Prints value and warnings to stdout/stderr. |
| **List Keys** | `locksmith list` | Shows all keys and their current status (Valid, Expiring, Expired). |
| **Remove Secret** | `locksmith delete my-service` | Permanently removes the key from all storage layers. |

#### Advanced Usage: DevOps Integration (Summon)
Locksmith supports the **Summon** tool, allowing secrets to be injected securely into environment variables for deployment scripts.
1.  Place secrets in a `secrets.yml` file, referencing the Locksmith key:
    ```yaml
    AWS_ACCESS_KEY_ID: !var aws/access-key
    ```
2.  Run the target command using Summon and the Locksmith provider:
    ```bash
    summon --provider locksmith -f secrets.yml docker run myapp
    ```

#### AI & Model Context Protocol (MCP)
Locksmith includes a dedicated MCP server (`locksmith mcp`). Developers can integrate this into AI tools (e.g., Cursor).
*   **Purpose:** Allows AI agents to treat the vault as a secure, read-only function call.
*   **Procedure:** Configure the AI tool to point to the `locksmith` command binary. The AI's request for a secret will trigger the mandatory biometric gate on the user's machine, ensuring the AI never bypasses hardware security. The MCP server explicitly bypasses any disk caches and does not expose `set` or `delete` tools, ensuring AI agents cannot silently modify or destroy credentials.

---

## Appendix A: Rotation Design (v2-lite)

### Product Alignment

Locksmith ships one fully functional release profile. Build tags in this repository (including `locksmith_admin`) are source-level compile controls for development and testing, not separate product editions.

Rotation design stays aligned with Locksmith's core purpose:
- local, biometric-gated secret storage
- predictable CLI workflows
- minimal trusted surface area

Rotation is user-invoked only. The application must not perform implicit rotation during read operations.

Expiration warnings are configuration-driven and default to a 10-day threshold.

### Goals

1. Keep rotation simple to reason about and operate.
2. Keep rotation secure by default.
3. Keep rotation usable in daily workflows.
4. Reuse existing Locksmith architecture instead of introducing new service layers.

### Non-Goals

1. No distributed orchestration engine.
2. No JWT identity/control plane model.
3. No cross-service transaction framework.
4. No mandatory remote scheduler in v2-lite.

### Existing Architecture (Source of Truth)

Rotation stays inside existing components:
- `pkg/locksmith/config.go`: rotation rule configuration
- `pkg/locksmith/rotation.go`: rotation execution logic
- `cmd/locksmith/cmd/rotate.go`: user-facing CLI

No `internal/engine` or centralized storage gateway is required for v2-lite.

### User Workflows

#### Rotate one secret

```bash
locksmith rotate <key>
```

Behavior:
1. Match key against configured rotation rule.
2. Execute configured handler.
3. Validate non-empty returned value.
4. Store rotated value in Locksmith using normal write path.
5. Print success/failure clearly.

#### Rotate expiring secrets

```bash
locksmith rotate --all
```

Behavior:
1. Enumerate secrets.
2. Identify expired/expiring secrets using configured threshold.
3. Rotate only keys with matching rotation rules.
4. Return summary: rotated, skipped, failed.

### Configuration Contract

Rotation rules are configured in `~/.locksmith/config.yml`.

Supported fields:
- `secret`: glob pattern (required)
- `rotator`: optional explicit handler ID (for example `url-json` or `github-oauth-reset`)
- `secret_type`: optional selector field used for handler auto-loading
- `owner_application`: optional selector field used for handler auto-loading
- `source_url`: optional selector field used for handler auto-loading
- `ttl`: optional rotated-secret TTL override (for example `24h`, `30d`)
- `timeout`: legacy alias for `ttl` (supported for backward compatibility)

Example:

```yaml
rotation:
    - secret: "github/*"
        rotator: "github-oauth-reset"
        secret_type: "oauth_token"
        owner_application: "github"
        source_url: "https://api.github.com/applications/<github_client_id>/token"
        ttl: "24h"
```

### Security Model

Core principles:
1. Never log secret values.
2. Keep secret bytes zeroed where possible after use.
3. Preserve existing biometric/keychain protections for storage operations.
4. Keep execution explicit and auditable.

Failure safety:
1. If handler execution fails, existing secret remains unchanged.
2. If storing rotated value fails, return an error and keep prior secret intact.

### Execution Semantics

`RotateSecret` flow:
1. Resolve matching rule by key pattern.
2. Build selector from secret metadata and rule fields (`secret_type`, `owner_application`, `source_url`).
3. Resolve rotator handler by explicit ID or selector auto-match.
4. Build operation timeout context (fixed default).
5. Execute handler and capture new secret value.
6. Determine expiration using handler-returned TTL when available; otherwise use rule `ttl` fallback; otherwise prior TTL/default.
7. Write rotated secret via normal Locksmith write path and persist selector context.
8. Clear temporary buffers before returning.

`RotateExpiringSecrets` flow:
1. List keys with metadata.
2. Skip valid keys.
3. Skip keys with no matching rule.
4. Attempt rotation per key.
5. Aggregate results into `rotated`, `skipped`, `failed`.

### Acceptance Criteria

1. `rotate <key>` rotates a matching key and updates the vault.
2. `rotate --all` rotates only expiring/expired keys with matching rules.
3. Handler failures do not overwrite existing secrets.
4. No secret values appear in stdout/stderr error paths.
5. Config examples match implemented fields.
6. Documentation reflects one shipped fully functional release model.