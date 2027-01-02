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

The latest fully green container-security job was CI run #938 on feature-branch commit \`1ab4969ab90c8b24afb01fb295e5cdd44ff1a663\`:

https://github.com/delulu-Subh/FraudLens/actions/runs/53266107905

- Production image build: passed.
- Minimal runtime import smoke test: passed.
- Non-root runtime identity: passed.
- CycloneDX SBOM generation: passed.
- Trivy HIGH/CRITICAL gate: passed.
- The scanner targeted the Wolfi OS packages and Python dependencies with the configured strict gate; no suppression or \`--ignore-unfixed\` exception is configured.

The retained workflow artifact is \`fraudlens-container-security\` (artifact ID \`18452897372\`, size 201,390 bytes, expiry 2027-01-16T07:33:38Z). It contains \`fraudlens-sbom.cdx.json\` and \`fraudlens-trivy.json\`. Artifact digest:

\`sha256:1c2a843441d2a9ef74c4ee2507c68948fdc5d6ac910c9d741329727276b9fe0b\`

This run supersedes the prior #937 checkpoint below; the #937 image metadata is kept as historical context. Every new release candidate must be built and scanned again, and its exact image digest and reports retained.

The image uses a multi-stage Chainguard Python build: \`cgr.dev/chainguard/python:latest-dev\` for the builder and \`cgr.dev/chainguard/python:latest\` for the runtime. The runtime image is configured to run as \`nonroot\`.

A passed Trivy gate is point-in-time evidence for the scanner version and vulnerability database used in CI. It does not prove absence of unknown vulnerabilities, application-level defects, configuration weaknesses, or vulnerabilities introduced by later base-image updates. The floating \`latest\` tags can resolve to different image contents; each release candidate must be scanned and its exact image digest and reports retained.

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
