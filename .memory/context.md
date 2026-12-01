# Project Context: Locksmith 🔐

## Current Focus
Implementing roadmap features (next: Application-Level Access Control / Binary Whitelisting).

## Active Tasks
- [x] Create `.memory` directory and populate with initial documentation.
- [x] Implement a system to auto-update context after significant changes.
- [x] Integrate Model Context Protocol (MCP) server with 100% biometric enforcement.
- [x] Establish mandatory 100% test coverage policy for new features.
- [x] Implement in-memory environment injection (`run` command) with full tests.
- [x] Implement biometric-protected SSH & GPG agent (Feature #2) with full tests.
- [x] Implement Rotation Hooks & Auto-Rotation (Feature #5) with full tests.
- [ ] Implement Application-Level Access Control / Binary Whitelisting (Feature #3).

## Recent Changes
- fix(build): emit Swift enclave bridge via swiftc -S + clang -c to avoid __LLVM section on CI (v3.5.2)
- fix(native,agent): use entitlement-free CryptoKit Secure Enclave bridge and support vault Ed25519 keygen (v3.5.1)
- feat(cli,doctor): ship UB-CLI-v2 ergonomics, itemized doctor, migrate dry-run & lease TTL probes (v3.5.0)
- feat(agent,plugins,doctor): add peer-attested SSH agent, Secure Enclave P-256 keys, migrate --shred, AWS/Docker/Kube plugins & workstation doctor (v3.4.3, RFC-2026-11-28-72)
- refactor(integrations): decouple private shield module into internal/redact & aiprovider (v3.4.2)

## Important Decisions
- **Context Persistence**: Decided to use the `.memory` folder for persistent AI-readable context.
- **Review Gating**: Implemented mandatory pre-commit gating for architectural compliance (v2 imports, memory zeroing, build tags).
- **Environment**: Recognized standard Bash environment for project automation.

## Open Questions
- **SHA Generation**: Need to run `make release` and update Homebrew SHAs once binaries are notarized.
- **Biometric Mocking**: Explore more standardized mocking patterns for native backends to maintain 100% coverage in CI.
