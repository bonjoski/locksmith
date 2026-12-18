# Workstation SSH Enclave Custody, Cloud Plugins & Credential Hygiene

> **Use Case:** Eliminate plaintext SSH keys, `~/.aws/credentials`, Base64 `~/.docker/config.json` auths, Kubernetes bearer tokens, and leaked shell-history/MCP tokens from developer workstations with hardware-backed biometric custody and zero coding-loop Hop Tax.  
> **Primary Commands:** `locksmith agent start`, `locksmith agent migrate --shred`, `locksmith agent keygen --enclave`, `locksmith aws-creds`, `docker-credential-locksmith`, `locksmith kube-token`, `locksmith doctor --workstation`  
> **Specification:** `RFC-2026-11-28-72`

---

## 1. Hardened SSH Agent & Hardware Secure Enclave Keys

### Generate a Non-Exportable Secure Enclave P-256 Key (macOS)
Private key bytes are generated inside the Apple Secure Enclave and **never enter Go heap RAM**:

```bash
locksmith agent keygen --enclave corp-github
```

### Generate an Opt-In Composite Post-Quantum SSH Key (`ssh-mldsa44-ed25519`, OpenSSH 10.6+)
Locksmith builds against `golang.org/x/crypto >= v0.62.0`, which prefers hybrid post-quantum `mlkem768x25519-sha256` key exchange by default (followed by P-384, P-521, and classical fallbacks) and supports opt-in OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` user and host keys without breaking `ssh.FixedHostKey` compatibility for legacy `ssh-ed25519` peers:

```bash
# Generate an ssh-mldsa44-ed25519 composite key directly in Locksmith's biometric vault (zero disk writes)
locksmith agent keygen pqc-github --type mldsa44-ed25519

# After running `locksmith agent start` and setting SSH_AUTH_SOCK (requires OpenSSH 10.6+ client for ssh-mldsa44-ed25519 display):
ssh-add -L

# Import an existing OpenSSH 10.6+ composite private key (unencrypted or passphrased)
locksmith agent migrate pqc-work ~/.ssh/id_mldsa44_ed25519 --passphrase-stdin --shred
```

Verify in Go client code via `agent.PreferredKeyExchanges()` (asserts `ssh.KeyExchangeMLKEM768X25519` is first) and `agent.NewSSHClientConfig(user, auth, hostKey, true)` (pins `hostKey` via `ssh.FixedHostKey` while promoting `ssh-mldsa44-ed25519` host keys ahead of legacy fallbacks).

### Migrate & Shred Existing OpenSSH Keys (Including Passphrased Keys)
Import an existing key into Locksmith biometric storage, save only the public key in `~/.locksmith/ssh_keys.json`, zero-overwrite + unlink the plaintext private key, and preserve `<key>.pub`:

```bash
# Unencrypted key
locksmith agent migrate personal ~/.ssh/id_ed25519 --shred

# Passphrase-protected key (reads passphrase safely from stdin)
locksmith agent migrate work ~/.ssh/id_ed25519_work --passphrase-stdin --shred
```

### Start the Peer-Attested `0600` SSH Agent
The socket is created inside a verified non-symlink `0700` `~/.locksmith` directory with `0600` permissions. Every connection is attested via `LOCAL_PEERPID`/`SO_PEERCRED` + `proc_pidpath` against an explicit caller allowlist (`/usr/bin/ssh`, `/opt/homebrew/bin/ssh`, `/usr/bin/git`, etc.) so rogue local scripts cannot dial `SSH_AUTH_SOCK`:

```bash
locksmith agent start
export SSH_AUTH_SOCK="$HOME/.locksmith/ssh-agent.sock"
```

---

## 2. Native Zero-Plaintext Credential Plugins

### AWS CLI (`credential_process`)
Store keys in Locksmith (`aws/<profile>/access_key_id`, `aws/<profile>/secret_access_key`, optional `aws/<profile>/session_token`), then configure `~/.aws/config` and remove `~/.aws/credentials`:

```ini
[profile dev]
region = us-west-2
credential_process = locksmith aws-creds dev
```

### Docker (`credsStore` via `docker-credential-locksmith`)
Symlink `docker-credential-locksmith -> locksmith` on `PATH` (or invoke `locksmith docker-cred <get|store|erase|list>`) and configure `~/.docker/config.json`:

```json
{
  "credsStore": "locksmith"
}
```

### Kubernetes (`ExecCredential`)
Store your cluster bearer token at `kube/<cluster>/token`, then reference `locksmith kube-token` in `~/.kube/config`:

```yaml
users:
- name: prod-us
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: locksmith
      args: ["kube-token", "prod-us"]
```

### Multi-Key GPG Pinentry (`SETKEYINFO`)
`locksmith pinentry` honors GPG Assuan `SETKEYINFO <keygrip>` and resolves `gpg/key/<keygrip>` with automatic fallback to `gpg/passphrase`.

---

## 3. Consolidated Workstation Credential Hygiene Audit

Run a read-only, zero-secret-leak audit covering `~/.ssh` permissions, unencrypted SSH keys, `~/.aws/credentials`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/.cargo/credentials.toml`, `~/.gem/credentials`, `~/.terraform.d/credentials.tfrc.json`, `~/.pgpass`, MCP JSON configs, and `~/.zsh_history`/`~/.zshrc`:

```bash
# Human-readable report with copy-pasteable fix-forward commands
locksmith doctor --workstation

# Machine-readable JSON report (0 Touch ID prompts, 0 raw secret values)
locksmith doctor --workstation --json
```
