# Recipe: Safe Plaintext `.env` Migration & Headless Lease Inspection (`locksmith migrate`)

> **Use Case ID:** `LCK-UC-05`  
> **Target Audience:** Developers Migrating Legacy Codebases, SREs, Autonomous Agent Operators  
> **Platform Engine:** `os.OpenRoot` Symlink-Safe Migration Engine + Ephemeral Lease Manager (`v3.5.0+`)  

---

## 1. Problem Statement

Legacy repositories routinely accumulate unencrypted `.env` or `.env.local` files containing live database credentials, API keys, and cloud tokens. Leaving them on disk exposes secrets to accidental commits, local malware, and AI coding agents — while blindly overwriting or shredding files without a preview or read-back confirmation risks operator data loss.

---

## 2. When to Use This

Use **`locksmith migrate .env --dry-run`** followed by **`locksmith migrate .env`** when onboarding an existing repository or eliminating plaintext `.env` files. Locksmith validates the file inside `os.OpenRoot` (blocking symlinks, binary files, and `>1MB` DoS payloads), previews key names and planned `.gitignore` rules without printing values, writes all secrets in a single amortized keychain session, verifies exact read-back value equality in the vault, hardens `.gitignore` while preserving `.env.example`, and retains `.env` by default (`--shred=false`) until you opt in with `--shred`.

---

## 3. Architecture & Dataflow

```mermaid
flowchart TD
    Env[".env (Plaintext KEY=VALUE)"] --> DryRun["1. locksmith migrate .env --dry-run [--json]<br/>(0 writes, 0 values printed, key names + byte lengths only)"]
    DryRun --> Migrate["2. locksmith migrate .env [--shred]"]
    Migrate --> OpenRoot["os.OpenRoot + Lstat Guard<br/>(rejects symlinks, binary, >1MB)"]
    OpenRoot --> Enclave["Single-Session Batch Write<br/>project/<repo>/<KEY> + ExplicitBzero"]
    Enclave --> Verify["Read-Back Value-Equality Gate<br/>(constant-time compare before any delete)"]
    Verify --> Gitignore["Harden .gitignore<br/>(.env, .env.*, !.env.example)"]
    Verify --> Shred["Opt-In Zero-Overwrite + fsync + Unlink<br/>(only when --shred is passed without --keep-source)"]
```

---

## 4. Prerequisites

1. **Locksmith:** Version `v3.6.2+` installed via `brew install bonjoski/tap/locksmith` (legacy mirror: `bonjoski/locksmith`).
2. **Target Project:** Repository root containing `.env` (or a named root-level env file such as `.env.local`).

---

## 5. Step-by-Step Recipe

### Step 1: Preview Migration Safely (`--dry-run`)
Inspect which keys will be imported, their target `project/<repo>/<KEY>` namespaces, byte lengths, and planned `.gitignore` updates with **zero keychain writes, zero disk edits, and zero raw secret values printed**:

```bash
locksmith migrate .env --dry-run
# Or machine-readable JSON for CI/agent pipelines:
locksmith migrate .env --dry-run --json
```

Expected output:
```text
✓ locksmith (dry-run): validated 3 secrets in .env -> project/my-app (0 writes, 0 values shown)
  • STRIPE_SECRET_KEY -> project/my-app/STRIPE_SECRET_KEY (32 bytes)
  • DATABASE_URL -> project/my-app/DATABASE_URL (48 bytes)
  • JWT_SIGNING_SECRET -> project/my-app/JWT_SIGNING_SECRET (64 bytes)
  .gitignore plan: +.env, .env.*, !.env.example
  Next: locksmith migrate .env --project my-app
```

### Step 2: Execute Migration (With Read-Back Verification & Unified Shredding Contract)
```bash
# Default (safe): import, verify read-back value equality, harden .gitignore, and retain .env until verified
locksmith migrate .env

# Verify stored keys, then opt in to zero-overwrite & unlink .env after direct backend read-back:
locksmith list --details
locksmith migrate .env --shred
# (harmonized with 'locksmith agent migrate --shred|--keep-source'; --keep-source always overrides --shred)
```

### Step 3: Check Active Lease TTL & Daemon Health (Headless / SSH / Multi-Agent Safe)
Before running headless or CI-like automation with `--non-interactive`, inspect your amortized 300s biometric lease TTL and resident daemon state with **zero Touch ID prompts**:

```bash
locksmith step-up --status --json
locksmith daemon status --json
```

If an active lease needs immediate revocation:
```bash
locksmith step-up --revoke --json
```

### Step 4: Run Your Project Without Plaintext `.env` Files
```bash
# Preferred (zero env-var exposure, FD-3 memory slice):
locksmith slice -- npm start

# Or standard ephemeral env injection:
locksmith run -- npm start
```

---

## 6. Verification & Expected Output

Verify that `.env` was safely retained (or removed if `--shred` was passed), `.env.example` was preserved, and your workstation passes `doctor`:

```bash
ls -la .env*
locksmith list --json
locksmith doctor
```

---

## 7. Security Invariants & Blast Radius

- **Zero Secret Disclosure:** Neither `--dry-run`, `--dry-run --json`, parse errors, nor `step-up --status` ever print or serialize raw `.env` values. All temporary parse buffers are scrubbed with `slice.ExplicitBzero`.
- **Read-Back Verification Gate:** Locksmith verifies every migrated key via constant-time read-back value equality before touching `.gitignore` or shredding `.env` (bypassing cache to read directly from the backend when `--shred` is requested). If read-back fails, `.env` is left completely untouched.
- **Symlink & Traversal Immunity:** Both `--dry-run` and live migration operate exclusively inside `os.OpenRoot(workspaceRoot)` with `Lstat` checks, rejecting symlinks (`.env -> ~/.ssh/id_rsa`) and path escapes (`../.env`) fail-closed.
- **Headless Exit-82 Contract:** In `--non-interactive` mode without an active lease, `migrate` fails fast with exit `82` and directs you to `locksmith step-up` or MCP `locksmith_checkout_lease` (never blocking on interactive Touch ID modals).

---

## 8. Troubleshooting & Common Pitfalls

- **Issue:** Migrating a custom root-level file such as `.env.staging`:
  ```bash
  locksmith migrate .env.staging --dry-run --project my-app
  locksmith migrate .env.staging --project my-app
  ```
- **Issue:** Stale daemon socket reported by `locksmith doctor` or `locksmith daemon health`:
  ```bash
  locksmith daemon gc --json
  ```
