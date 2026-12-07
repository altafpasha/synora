# Synora DevSecOps CI/CD Security Pipeline

Synora enforces automated security gates across pull requests, `main` pushes, and tagged releases using reusable least-privilege GitHub Actions workflows under `.github/workflows/`.

## Workflow Architecture

| Workflow | Trigger | Role |
|---|---|---|
| `.github/workflows/ci.yml` | `pull_request`, `push`, `workflow_dispatch` | Orchestrates quality/security tests, SAST/secrets/dependencies, and IaC/installer gates; triggers auto-tag only on `main` after all gates pass |
| `.github/workflows/reusable-quality-tests.yml` | `workflow_call` | Manifest parity, TypeScript check, plugin build & tests, server unit/integration/security tests |
| `.github/workflows/reusable-sast-secrets.yml` | `workflow_call` | Gitleaks full-history secret scan, CodeQL SAST, Semgrep SAST, `npm audit` policy gate, OSV-Scanner |
| `.github/workflows/reusable-infra-installer.yml` | `workflow_call` | Hadolint, Docker Compose config validation, Trivy IaC/Dockerfile misconfig scan, Checkov, `bash -n`, ShellCheck, shfmt, `actionlint`, `zizmor` |
| `.github/workflows/release.yml` | Version tag `[0-9]+.[0-9]+.[0-9]+`, `workflow_call`, `workflow_dispatch` | Re-runs all security gates, builds/scans container image (Trivy), generates SPDX & CycloneDX SBOMs (Syft), pushes & signs image with Cosign OIDC, attests artifacts, and publishes release assets + reports |

## Security Tools & Scanners

- **SAST:** GitHub CodeQL (`javascript-typescript`, `security-extended`) + Semgrep (`p/security-audit`, `p/javascript`, `p/typescript`, `.semgrep.yml`)
- **Secrets:** Gitleaks with `.gitleaks.toml` (detects `syn_dev_` tokens, 64-hex `SYNORA_API_KEY`, CouchDB credentials, Cloudflare Tunnel tokens, private keys)
- **Dependencies:** `npm audit` + `.github/security/check-policy.mjs`, Google OSV-Scanner (`plugin/package-lock.json`, `server/package-lock.json`), Dependabot (`.github/dependabot.yml`)
- **Containers & IaC:** Hadolint (`server/Dockerfile`), Trivy (`config` & `image`), Checkov (`deployment/`), `docker compose config`
- **Installers & CI Hardening:** `bash -n`, ShellCheck, `shfmt`, `actionlint`, `zizmor`
- **Supply Chain:** Syft (SPDX + CycloneDX SBOMs), Cosign (GitHub OIDC keyless container signing), `actions/attest-build-provenance`

## Security Gates Policy

| Finding / Condition | CI / Release Policy |
|---|---|
| Critical vulnerability (code, dependency, container, IaC) | **Block immediately** (cannot be waived) |
| High vulnerability | **Block release** unless formally waived in `.github/security/exceptions.yml` with owner, justification, compensating control, and expiry date (<= 90 days) |
| Medium vulnerability | Report via SARIF / artifacts and track |
| Low / Info finding | Report cleanly without blocking builds |
| Confirmed secret leak | **Block immediately** |
| Failed Synora security tests | **Block release** |
| Missing SPDX or CycloneDX SBOM | **Block release** |
| Missing or invalid container signature | **Block deployment** |

## Workflow Hardening Controls

- Third-party GitHub Actions pinned to immutable **40-character commit SHAs**.
- Workflow and job-level **least-privilege `permissions`** (`contents: read` by default; elevated `security-events: write` / `packages: write` / `id-token: write` scoped strictly to jobs that require them).
- Zero `pull_request_target` triggers; untrusted PRs never receive release secrets or `packages: write` access.
- `persist-credentials: false` on read-only repository checkouts and environment-bound inputs to prevent shell/template injection (`zizmor`-checked).

## GitHub Repository Settings Required

Enable under **Repository -> Settings -> Code security and analysis**:
1. **Dependency graph** (free for public/private repos) — enables OSV/Dependabot tracking.
2. **Dependabot alerts** & **Dependabot security updates** (free) — pairs with `.github/dependabot.yml`.
3. **Private vulnerability reporting** (free for public repos) — enables Security Advisories intake.
4. **Code scanning (CodeQL & SARIF uploads)** — free for **public repositories**; requires a **GitHub Advanced Security (GHAS)** license on private repositories.
5. **Secret scanning & Push protection** — built-in secret scanning is free for **public repositories** (push protection & custom patterns may require GHAS on private/org repositories); Gitleaks in CI provides coverage on every branch regardless of plan.
6. **Workflow permissions & environments:** Enable `Read repository contents and packages permissions` as default token mode and protect release/registry publishing rules under branch protection for `main` and immutable version tags.

## Running Checks Locally

```bash
# 1. Build & run plugin tests (including cryptographic security properties)
npm --prefix plugin ci
npm --prefix plugin run build
npm --prefix plugin test

# 2. Run server unit, integration & DevSecOps security suites
npm --prefix server ci
npm --prefix server test

# 3. Run dependency & waiver policy gate
node .github/security/check-policy.mjs

# 4. Validate shell installers & Docker Compose configs
bash -n docs/install.sh installer/*.sh installer/lib/*.sh
SYNORA_API_KEY=0123456789abcdef0123456789abcdef SYNORA_DOMAIN=sync.example.com ACME_EMAIL=test@example.com COUCHDB_USER=synora COUCHDB_PASSWORD=testpass CLOUDFLARE_TUNNEL_TOKEN=test-token \
  docker compose -f deployment/lite/docker-compose.yml --profile quick --profile named config --quiet
SYNORA_API_KEY=0123456789abcdef0123456789abcdef SYNORA_DOMAIN=sync.example.com ACME_EMAIL=test@example.com COUCHDB_USER=synora COUCHDB_PASSWORD=testpass CLOUDFLARE_TUNNEL_TOKEN=test-token \
  docker compose -f deployment/standard/docker-compose.yml --profile quick --profile named --profile caddy config --quiet

# 5. Optional local security CLI suite (when installed locally via Homebrew/Docker)
# gitleaks detect --config .gitleaks.toml
# trivy config --config .github/security/trivy.yaml .
# hadolint server/Dockerfile
# shellcheck docs/install.sh installer/*.sh installer/lib/*.sh
# actionlint && zizmor .github/workflows
```
