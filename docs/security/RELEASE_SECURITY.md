# Release Security & Artifact Verification

Synora's release workflow (`.github/workflows/release.yml`) separates untrusted pull request execution from release artifact creation and enforces a strict verify-before-publish pipeline.

## Release Sequence (`<major>.<minor>.<patch>` Tag)

1. **Full Tests & Quality Checks:** Manifest/version parity, TypeScript check, plugin bundle & crypto security tests, server API & DevSecOps security tests.
2. **SAST, Secrets & Dependency Gates:** Gitleaks, CodeQL, Semgrep, `npm audit` policy check, and OSV-Scanner.
3. **Infrastructure & Installer Checks:** Hadolint, Docker Compose validation, Trivy IaC scan, Checkov, `bash -n`, ShellCheck, shfmt, `actionlint`, `zizmor`.
4. **Container Build, Scan, SBOM & Signing (`build-scan-sbom-sign-server`):**
   - Builds `ghcr.io/<owner>/synora-server` OCI image locally first (`load: true`).
   - Runs **Trivy image scan** (blocks on unwaived `CRITICAL`/`HIGH` CVEs).
   - Generates **Syft SPDX** and **CycloneDX** SBOMs (blocks if missing).
   - Pushes image to GHCR **only after** scan + SBOM gates pass, records immutable SHA-256 digest, and signs the image digest using **Cosign keyless OIDC** (`id-token: write`, zero stored private signing keys).
   - Immediately verifies the Cosign signature against GitHub Actions OIDC identity (`cosign verify`).
5. **Release Checksums, Attestations & Publishing (`publish-release`):**
   - Attests plugin build artifacts (`main.js`, `manifest.json`, `styles.css`), SBOMs, and security report bundle via `actions/attest-build-provenance`.
   - Computes `SHA256SUMS.txt` across release files and publishes the GitHub Release.
   - **Zero automatic production deployment** occurs during CI/release.

## Verifying Synora Releases Before Deploying

### Verify Container Image Signature (Cosign OIDC)

```bash
IMAGE="ghcr.io/altafpasha/synora-server:<version>"

cosign verify "$IMAGE" \
  --certificate-identity-regexp="^https://github.com/altafpasha/synora/.github/workflows/release.yml@" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"
```

### Verify Release Checksums & GitHub Build Provenance

```bash
sha256sum -c SHA256SUMS.txt

# Verify Obsidian plugin & SBOM provenance using GitHub CLI
gh attestation verify plugin/main.js --owner altafpasha
gh attestation verify synora-server-<version>.spdx.json --owner altafpasha
```
