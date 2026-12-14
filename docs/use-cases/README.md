# 💡 Locksmith End-User Use Cases & Recipes

> **Repository:** [`github.com/bonjoski/locksmith`](https://github.com/bonjoski/locksmith)  
> **Classification:** Developer Recipes & Task-Oriented Guides  
> **Source of Truth:** Authoritative Standard  

---

## Overview

**Locksmith** is a sovereign biometric hardware secrets vault and Model Context Protocol (MCP) provider for macOS (Touch ID / Secure Enclave) and Windows (Windows Hello / TPM). It provides zero-plaintext-on-disk secret management, in-memory fragmented slicing, ephemeral credential leases, and local SPIFFE X.509 certificate authority capabilities.

This directory provides task-oriented recipes solving common secret management and developer experience challenges.

---

## 📚 Recipe Catalog

| Recipe | Problem Addressed | Primary CLI Commands | Platform Mechanism |
| :--- | :--- | :--- | :--- |
| **[01. Biometric Touch ID Secrets Checkout](01-touch-id-secret-checkout.md)** | Retrieve sensitive API keys and tokens requiring Touch ID verification, with immediate memory scrubbing. | `locksmith get <secret>` | Secure Enclave / Touch ID |
| **[02. Zero-Plaintext MCP Secret Injection](02-mcp-secret-injection.md)** | Serve credentials directly to Claude Code / Cursor over local MCP JSON-RPC with automatic TTL expiration—no cleartext `.env` on disk. | `locksmith agent`<br/>`locksmith-mcp` | MCP Protocol / In-Memory Slicing |
| **[03. Ephemeral Subshell Environment Injection](03-ephemeral-subshell-injection.md)** | Spawn an interactive terminal or subshell with secrets injected into RAM for 300 seconds, automatically scrubbed on exit. | `locksmith env --ttl 300s -- bash` | RAM Environment Injection |
| **[04. Sovereign Local SPIFFE CA Issuance](04-spiffe-svid-issuance.md)** | Issue short-lived, cryptographically signed X.509 SVID certificates to authenticate local microVMs and workloads. | `locksmith ca issue --spiffe-id <id>` | SPIFFE Workload API |
| **[05. Automated Plaintext `.env` Migration](05-migrate-plaintext-env.md)** | Scan projects for hardcoded plaintext `.env` files and migrate them into the biometric keychain with one command. | `locksmith doctor --migrate` | Enclave Migration Tool |
| **[06. Workstation SSH Enclave Custody, Cloud Plugins & Hygiene Doctor](workstation-ssh-and-cloud-custody.md)** | Run peer-attested `0600` SSH agent + non-exportable Secure Enclave P-256 keys, migrate/shred `~/.ssh` keys, replace plaintext AWS/Docker/Kube dotfiles with native plugins, and run zero-secret workstation hygiene audits. | `locksmith agent start`<br/>`locksmith agent migrate <name> <key> --shred`<br/>`locksmith aws-creds <profile>`<br/>`locksmith doctor --workstation` | Secure Enclave + Peer Auth + Native Plugins |
| **[07. Workstation Credential Plugins (All 6 Helpers)](07-workstation-credential-plugins.md)** | Configure `aws-creds`, `docker-cred`, `kube-token`, `credential`, `git-sign`, and `agent status/health/env/gc` with zero plaintext credentials on disk. | `locksmith aws-creds <profile>`<br/>`locksmith docker-cred`<br/>`locksmith kube-token`<br/>`locksmith agent env` | Hardware Keychain + Peer-Attested Socket |
| **[08. Zero-Disk Docker BuildKit Ephemeral Secret Injection](buildkit-ephemeral-secrets.md)** | Inject secrets ephemerally into Docker BuildKit (`--mount=type=secret`) from amortized biometric leases with zero `.env` files, zero OCI layer/history residue, and OIDC guidance for CI runners. | `locksmith docker-build --secret npm_token=ci/npm/token -- -t app:v1 .` | BuildKit Ephemeral Secret Mounts |
| **[09. CNSA 2.0 `ML-DSA-87` Sovereign CA, Composite Enclave Attestation & DSSE](cnsa2-mldsa87-ca-and-dpop.md)** | Issue FIPS 204 `ML-DSA-87` + `ECDSA P-384` dual-root CAs and SPIFFE SVIDs, wrap Apple Secure Enclave P-256 assertions in `ML-DSA-87`, and sign amortized per-session `ML-DSA-87` DSSE receipts. | `locksmith ca init`, `locksmith ca issue --spiffe`, `locksmith step-up` | FIPS 204 ML-DSA-87 & HKDF-SHA512 |
