# Container image security and SBOM policy

**Current CI status: the container release gate passed on the current feature-branch checkpoint.** This is evidence for one image build, not a permanent vulnerability-free guarantee or an independent production security certification.

## CI controls

The CI workflow:

1. Builds the production Dockerfile with `docker build --pull`.
2. Smoke-tests required runtime imports and confirms the container runs as a non-root identity.
3. Generates a CycloneDX JSON SBOM using Syft.
4. Scans the built image using Trivy for HIGH and CRITICAL vulnerabilities.
5. Uploads the SBOM and raw Trivy JSON report even when the scan step fails.

The scanner gate uses `--severity HIGH,CRITICAL --exit-code 1`. No CVE suppression or `--ignore-unfixed` exception is configured. A finding without a vendor fixed version therefore remains visible and blocks the image gate. The generated SBOM is a separate artifact from the vulnerability report.

The Python dependency audit (`pip-audit --skip-editable`) is a different control. A clean Python-package audit does not establish that the operating-system packages in the container are free of vulnerabilities.

## Latest verified scan

Workflow run #910, feature-branch commit `507fb4e8a7239e37f677233ee46448c19d33b676`:

https://github.com/delulu-Subh/FraudLens/actions/runs/53253198226

- Production image build: passed.
- Minimal runtime import smoke test: passed.
- Non-root runtime identity: passed.
- CycloneDX SBOM generation: passed.
- Trivy HIGH/CRITICAL gate: passed.
- Trivy OS target: Wolfi.
- Trivy Python package target: Python.
- HIGH findings: 0.
- CRITICAL findings: 0.
- SBOM component count: 2,053.
- SBOM generation timestamp: 2027-01-02T05:22:45Z.
- Trivy image ID: `sha256:bed6d8930dc6e902bea51f90aaf163f1daaf17df59f2aac11d08d1409de04634`.

The retained workflow artifact is `fraudlens-container-security` (artifact ID `18447722872`). It contains `fraudlens-sbom.cdx.json` and `fraudlens-trivy.json`. Artifact digest:

`sha256:f805af1a59f6bdf2ea3570a56cc336311352c33c7abcf567034b9bc4327c013b`

The image uses a multi-stage Chainguard Python build: `cgr.dev/chainguard/python:latest-dev` for the builder and `cgr.dev/chainguard/python:latest` for the runtime. The runtime image is configured to run as `nonroot`.

A zero-finding result means that this Trivy version and vulnerability database did not identify HIGH or CRITICAL findings in the scanned image at that point in time. It does not prove absence of unknown vulnerabilities, application-level defects, configuration weaknesses, or vulnerabilities introduced by later base-image updates. The floating `latest` tags also mean that later builds can resolve to different image contents; each release candidate must be scanned and its exact image digest and reports retained.

## Historical scan evidence

Workflow run #875, commit `cf6740aa3259870677071fcfc35c2bd99984191c`:

https://github.com/delulu-Subh/FraudLens/actions/runs/53204283010

That earlier Debian 13.8 (Trixie) image scan found 17 distinct HIGH CVEs, zero CRITICAL CVEs, and 54 package-level HIGH finding records. Trivy reported no fixed version for those findings in the scanned image. The strict gate correctly failed.

The subsequent switch to the Chainguard/Wolfi image was validated by the successful #910 build and scan above. The old Debian findings are retained here as historical evidence and must not be represented as findings in the current Wolfi image.

## Release policy

1. Re-run the image build and scan for every release candidate and after base-image or dependency changes.
2. Retain the exact image digest, SBOM and raw scanner report for each candidate.
3. Review every new HIGH/CRITICAL finding against the vendor advisory, package status, runtime attack surface and actual configuration.
4. Keep the strict CI gate enabled. Do not hide findings with blanket suppressions or `--ignore-unfixed`.
5. Any exception must be explicit, time-bounded and approved by the security owner. No blanket exception is approved by this document.
6. Pin base images by immutable digest for a production release, then schedule controlled digest updates and rebuilds.

The #910 image passed the repository's configured CI container-security gate. Production release approval still requires deployment-specific configuration review, immutable base-image pinning, secret management, runtime hardening and operational acceptance.
