# Zero-Disk Docker BuildKit Ephemeral Secret Injection (`locksmith docker-build`)

> **Pillar:** `bonjoski/locksmith` (Public OSS)  
> **RFC Reference:** `RFC-2026-11-27-68` (Sub-8-Second Secret Defense)  
> **Goal:** Eliminate `ARG`/`ENV`/`.env` container build secrets on developer workstations and replace static CI cloud keys with GitHub Actions OIDC.

---

## 1. Why `ARG`, `ENV`, and `.env` Fail in Container Builds

1. **`ARG` and `ENV` persist forever in OCI metadata:** Values passed via `docker build --build-arg AWS_SECRET_ACCESS_KEY=...` are recorded in image `config.json` (`config.Env` and `history[].created_by`), readable by anyone who pulls the image.
2. **`COPY . .` + `.env` bakes keys into immutable layers:** Even if a later `RUN rm .env` layer deletes the file, the original layer remains verbatim inside the pushed image and is harvested by automated registry scanners in under 8 seconds.

---

## 2. Local Workstation Solution: `locksmith docker-build`

`locksmith docker-build` leases credentials from Locksmith's amortized 300-second biometric session (`Touch ID` / `Windows Hello` / `TPM2`) and injects them strictly into BuildKit's ephemeral `--mount=type=secret` mechanism (`DOCKER_BUILDKIT=1 docker build --secret id=<id>,env=LOCKSMITH_BK_<N>`):

- **Zero disk residue:** No `.env` files and no temporary secret files written to the workspace or `/tmp`.
- **Default-deny flag & smuggling guard:** Rejects **all** caller-supplied `--secret`, `--ssh`, `--builder`, `-H`/`--host`, and `--config` flags in `dockerArgs`, pins `DOCKER_CONTEXT=default` / `BUILDX_BUILDER=default` and rejects non-local `DOCKER_HOST` or `DOCKER_CONFIG`/`BUILDX_CONFIG` overrides unless `--allow-remote-daemon` is explicitly set, and rejects `--build-arg` credential smuggling (sensitive names, reserved `LOCKSMITH_BK_*` names, explicit secret values, and valueless ambient env lookups).
- **Immediate post-`Start` buffer zeroization:** Every mutable `[]byte` secret buffer leased from Locksmith is zeroized via `slice.ExplicitBzero` and `cmd.Env` references are cleared immediately after spawning `docker` (with `SIGINT`/`SIGTERM` forwarded cleanly to the child). *(Note: because Go's `os/exec` requires `[]string` for `execve` env transport, immutable string copies exist briefly inside the child-spawn window until GC).*

### Step 1: Update Your `Dockerfile` to Use BuildKit `--mount=type=secret`

```dockerfile
# syntax=docker/dockerfile:1.7
FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./

# Mount secret ephemerally at /run/secrets/npm_token during this RUN layer only.
# Nothing is written to the resulting image layer or OCI history.
RUN --mount=type=secret,id=npm_token \
    NPM_TOKEN="$(cat /run/secrets/npm_token)" npm ci --ignore-scripts

COPY . .
RUN npm run build
```

### Step 2: Run the Build Through Locksmith

```bash
# Single secret (standard docker build)
locksmith docker-build \
  --secret npm_token=ci/npm/read-token \
  -- -t ghcr.io/your-org/app:v1 .

# Multiple secrets with docker buildx
locksmith docker-build --buildx \
  --secret npm_token=ci/npm/read-token \
  --secret pip_index=ci/pypi/token \
  -- --platform linux/amd64,linux/arm64 -t ghcr.io/your-org/app:v1 .
```

### Step 3: Verify Zero Layer Residue

```bash
docker history --no-trunc ghcr.io/your-org/app:v1 | grep -i token || echo "CLEAN: zero history residue"
```

---

## 3. CI Runners: Use Native OIDC (Never Port Biometric Vaults to CI)

`locksmith` is purpose-built for **hardware-rooted biometric custody on local developer workstations** (`Touch ID` / `TPM2`). On ephemeral CI runners (GitHub Actions), **never** store long-lived static AWS/GCP/registry keys in CI Secrets:

- Grant `permissions: id-token: write` on the workflow job.
- Exchange the short-lived GitHub OIDC JWT directly with AWS STS (`aws-actions/configure-aws-credentials`), GCP Workload Identity Federation (`google-github-actions/auth`), or GitHub Container Registry (`GITHUB_TOKEN` with `packages: write`).
- Use the SHA-pinned `bonjoski/.github` workflow template (`workflow-templates/oci-oidc-build-push.yml`) for ready-to-use OIDC container builds.
