# Workstation Credential Plugins (`aws-creds`, `docker-cred`, `kube-token`, `git-sign`, `credential`, `agent`)

> **Repository:** [`github.com/bonjoski/locksmith`](https://github.com/bonjoski/locksmith)  
> **Safety Tiers:** `[Plugin: Raw-Stdout]` (native client helpers) & `[Agent-Safe: Opaque]` (signing & SSH agent custody)

---

## Overview

Developers commonly leave long-lived plaintext tokens in `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.git-credentials`, and `~/.ssh/id_*`. Locksmith replaces all six credential stores with native OS/CLI plugins backed by Touch ID / Secure Enclave and amortized 300s biometric leases.

Before configuring any plugin, verify your workstation state (zero Touch ID prompts):

```bash
locksmith doctor --json
```

---

## 1. AWS CLI (`aws-creds`) — `[Plugin: Raw-Stdout]`

Configure `~/.aws/config` to invoke `locksmith aws-creds <profile>` via AWS `credential_process`:

```ini
[profile prod-readonly]
credential_process = locksmith aws-creds prod-readonly
```

Test non-interactively (after `locksmith step-up`):

```bash
locksmith exists aws/prod-readonly/access_key_id
aws sts get-caller-identity --profile prod-readonly
```

---

## 2. Docker CLI (`docker-cred`) — `[Plugin: Raw-Stdout]`

Symlink or install `docker-credential-locksmith` alongside `locksmith`, then set `credsStore` in `~/.docker/config.json`:

```json
{
  "credsStore": "locksmith"
}
```

Or test directly via stdio protocol:

```bash
printf 'https://index.docker.io/v1/' | locksmith docker-cred get
```

---

## 3. Kubernetes `kubectl` (`kube-token`) — `[Plugin: Raw-Stdout]`

Configure `~/.kube/config` to request `ExecCredential` JSON tokens:

```yaml
users:
  - name: dev-cluster
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: locksmith
        args: ["kube-token", "dev-cluster"]
```

---

## 4. Git Credential Helper (`credential` / `git-credential-locksmith`) — `[Plugin: Raw-Stdout]`

Register Locksmith as Git's credential helper instead of storing plaintext `~/.git-credentials`:

```bash
git config --global credential.helper "!locksmith credential"
```

---

## 5. Hardware-Backed Git Commit Signing (`git-sign`) — `[Agent-Safe: Opaque]`

Route Git commit and tag signing through Locksmith's hardware-enclosed signing helper without exporting raw private keys to disk:

```bash
git config --global gpg.program "locksmith git-sign"
```

---

## 6. Peer-Attested SSH Agent & Secure Enclave Keys (`agent`) — `[Agent-Safe: Opaque]`

Generate a non-exportable Secure Enclave P-256 SSH key or migrate an OpenSSH key into Touch ID custody, then manage the `0600` Unix domain socket:

```bash
locksmith agent keygen work-ssh
locksmith agent start --socket ~/.locksmith/ssh-agent.sock
eval "$(locksmith agent env)"
locksmith agent status --json
locksmith agent health --json
locksmith agent gc
```

---

## Troubleshooting Headless / Exit `82` Errors

If an autonomous tool invokes a vault-backed plugin under `--non-interactive` without an active session lease, Locksmith fails closed with exit `82`:

1. Inspect remaining lease TTL (0 Touch ID prompts): `locksmith step-up --status --json`
2. Pre-warm an amortized 300s session over a local TTY: `locksmith step-up` or `locksmith daemon start`
3. Prefer `[Agent-Safe: Opaque]` paths (`locksmith exists <key>`, `locksmith slice <key> -- <cmd>`, MCP `locksmith_checkout_lease`) whenever raw secret values are not strictly required by an external CLI plugin.
