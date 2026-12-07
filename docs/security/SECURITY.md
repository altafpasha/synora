# Synora Security Policy

## Supported Versions

Security fixes are backported to the current stable release branch (`main`):

| Component | Supported Version | Support Status |
|---|---|---|
| Obsidian Plugin (`plugin/`) | Latest `0.4.x` release | Supported |
| Synora Server (`server/`) | Latest `0.4.x` release | Supported |
| Deployment & Installers | Latest `main` | Supported |
| Older `0.3.x` / `0.2.x` releases | Upgrade recommended | End-of-support |

## Reporting a Vulnerability (Responsible Disclosure)

Please **do not** open a public GitHub issue for unpatched security vulnerabilities, secret exposures, or cryptographic bypasses.

### How to Report
1. **GitHub Private Security Advisories (Preferred):**
   Submit a confidential report via the repository's **Security -> Advisories -> Report a vulnerability** tab at `https://github.com/altafpasha/synora/security/advisories/new`.
2. **Direct Maintainer Contact:**
   If private advisories are unavailable, contact the repository maintainer via GitHub profile (`@altafpasha`) referencing `[SECURITY] Synora` without posting exploit payloads or sensitive keys publicly.

### What to Include
- Affected component (`plugin`, `server`, `installer`, `deployment`, or CI workflow) and version/commit SHA.
- Clear reproduction steps, HTTP requests, or proof-of-concept test case.
- Impact assessment (confidentiality, integrity, authentication, key isolation, or availability).

### Response Targets
- **Initial acknowledgment:** within 48 hours
- **Triage & severity assignment:** within 5 business days
- **Critical/High patch & coordinated disclosure target:** see [VULNERABILITY_RESPONSE.md](./VULNERABILITY_RESPONSE.md)

## Security Architecture Highlights

- **Per-device bearer credentials:** Initial setup uses a one-time bootstrap key (`SYNORA_API_KEY`); paired devices receive scoped, SHA-256-hashed, individually revocable tokens (`syn_dev_...`).
- **Short-lived QR enrollment:** Pairing codes expire after 5 minutes (`300s`), are single-use (`redeemPairing`), rate-limited, and never contain permanent device tokens, `SYNORA_API_KEY`, or private encryption keys.
- **Zero-knowledge optional E2EE (`SYN2` / legacy `SYN1`):** Client-side `AES-256-GCM` note/metadata encryption, `HMAC-SHA-256` blinded path digests (`e2ee/<digest>`), `Argon2id` recovery wrapping, and hybrid `ML-KEM-768` + `X25519` key encapsulation envelopes.
- **Isolated deployment & hardened CI/CD:** Non-root read-only server containers, internal-only CouchDB bridge networking, pinned GitHub Actions SHAs, Trivy/Hadolint/Checkov IaC checks, Syft SBOMs, and Cosign OIDC image signing. See [SECURITY_PIPELINE.md](./SECURITY_PIPELINE.md) and [THREAT_MODEL.md](./THREAT_MODEL.md).
