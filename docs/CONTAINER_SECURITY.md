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

The latest fully green container-security job was CI run #982 on candidate baseline commit `d50510e45b61d1f50055896713a815a36d8be34a`:

https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678

- Production image build: passed. Docker image ID: `sha256:e7782231e2a21170bac485571035ae67bd58324e9a4e6ef8d44592e970b8100e`.
- Minimal runtime import smoke test and non-root identity: passed.
- CycloneDX SBOM generation: passed.
- Trivy 0.77.0 HIGH/CRITICAL gate: passed with `--exit-code 1` and no finding suppressions. The vulnerability database was downloaded during the run.
- Sigstore build-provenance attestation for the SBOM file: created, signed by the Public Good Sigstore instance, uploaded to Rekor and published in the repository.

The attestation subject is `fraudlens-sbom.cdx.json@sha256:79224c0be3b0f81b5f06a4fe6386fd66d40f915b15b6e2849dd748a09f326964`.

- [Repository attestation](https://github.com/delulu-Subh/FraudLens/attestations/90116489)
- [Sigstore Rekor entry](https://search.sigstore.dev?logIndex=4701680619)
- SBOM attestation artifact: `fraudlens-sbom-provenance`, ID `18469352592`, 6,485 bytes, ZIP SHA-256 `sha256:27b35d3832b5392c1d1c3ecc58d03a7c9e1cee7a274f5d43ecd8833a262cf9ee`.
- Container report artifact: `fraudlens-container-security`, ID `18469765410`, 201,376 bytes, ZIP SHA-256 `sha256:3f7f242f7d10c942cda63aa0686109f3b1fc9604f4e36cb68320dfe118b85800`.
- Both artifacts expire **2027-04-02 13:46:02 UTC**. Download and archive them before expiry.

The attestation proves the SBOM file's build provenance. It is not an OCI image signature/attestation, does not prove SBOM completeness and is not a production release approval. The ZIP digests above are not the container image ID. Every release candidate must be built and scanned again; retain the exact image identity, reports and provenance together.

## Immutable base-image references

The production Dockerfile pins both Chainguard stages to immutable OCI manifest digests. CI #982 successfully rebuilt the image using these same pinned references:

- Builder \`cgr.dev/chainguard/python:latest-dev\`: \`sha256:ddadf277d6c6b976870f996a390e1fc912e3a7f685d83a75182f42a739027f89\`.
- Runtime \`cgr.dev/chainguard/python:latest\`: \`sha256:07df561794ce9b796f55ec89c29de77550fdf758c666790822d8dd7485aa70f3\`.

The readable tags are retained beside the digest for maintainability, but the digest is the immutable image identity used by Docker. A CI policy step rejects either stage if its digest is missing or malformed. To refresh a base image, resolve the publisher's current manifest digest, review the vendor changelog and vulnerability impact, update both the Dockerfile references in a dedicated commit, and require a full successful build, non-root smoke test, SBOM and strict Trivy scan before accepting the change. Never copy a tag-only reference into a production release.

The image uses a multi-stage Chainguard Python build: the builder uses the \`latest-dev\` variant and the runtime uses the minimal \`latest\` variant. The runtime image is configured to run as \`nonroot\`.

A passed Trivy gate is point-in-time evidence for the scanner version and vulnerability database used in CI. It does not prove absence of unknown vulnerabilities, application-level defects, configuration weaknesses, or vulnerabilities introduced by later dependency updates. Every release candidate must be scanned and its exact image digest and reports retained.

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

The #982 feature-branch image passed the repository's configured CI container-security gate. The SBOM file has a Sigstore build-provenance attestation; image-level signing/attestation, deployment-specific configuration review, secret management, runtime hardening and operational acceptance remain separate release requirements.
