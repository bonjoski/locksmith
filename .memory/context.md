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
- feat(cnsa2): upgrade CA, SVID, DSSE, StepUp, Composite SE+PQC, and sovereign digests to ML-DSA-87 and SHA-512 (v3.6.0)
- fix(crypto): enforce >=2048-bit RSA guard in GitHub App rotator and 32-byte AES-256 cache keys (v3.5.6)
- feat(buildkit): add zero-disk `locksmith docker-build` ephemeral BuildKit secret injection (v3.5.5)
- ci(dependabot): group github/codeql-action/* updates for atomic version parity
- Merge pull request #133 from bonjoski/dependabot/cargo/desktop/src-tauri/cargo-1cadb97a2a

## Important Decisions
- **Context Persistence**: Decided to use the `.memory` folder for persistent AI-readable context.
- **Review Gating**: Implemented mandatory pre-commit gating for architectural compliance (v2 imports, memory zeroing, build tags).
- **Environment**: Recognized standard Bash environment for project automation.

## Open Questions
- **SHA Generation**: Need to run `make release` and update Homebrew SHAs once binaries are notarized.
- **Biometric Mocking**: Explore more standardized mocking patterns for native backends to maintain 100% coverage in CI.
