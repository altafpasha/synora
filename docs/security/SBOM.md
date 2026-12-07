# Software Bill of Materials (SBOM)

Synora generates signed/attested Software Bills of Materials for every tagged server container release using **Anchore Syft**.

## Formats & Release Artifacts

Each release (`release.yml`) produces and attaches two standard machine-readable SBOMs for the Synora server OCI image (`synora-server`):

1. **SPDX JSON:** `synora-server-<tag>.spdx.json` (`spdx-json` format)
2. **CycloneDX JSON:** `synora-server-<tag>.cdx.json` (`cyclonedx-json` format)

## Policy Gate

Release publishing (`publish-release`) **blocks** if either `synora-server-<tag>.spdx.json` or `synora-server-<tag>.cdx.json` is missing or empty. Both SBOMs are covered by:
- `SHA256SUMS.txt` attached to the GitHub Release
- GitHub artifact build provenance attestation (`actions/attest-build-provenance`)

## Generating & Inspecting SBOMs Locally

```bash
# Build server image locally
docker build -t synora-server:local ./server

# Generate SPDX and CycloneDX SBOMs using Syft
syft synora-server:local -o spdx-json=synora-server-local.spdx.json
syft synora-server:local -o cyclonedx-json=synora-server-local.cdx.json

# Scan generated SBOM for CVEs offline/online with Trivy or Grype
trivy sbom synora-server-local.cdx.json
```
