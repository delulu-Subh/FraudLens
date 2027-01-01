# Container image security and SBOM policy

**Current status: container release gate blocked by an unresolved base-image finding set.** This document records the current evidence; it is not a risk acceptance, waiver or production approval.

## CI controls

The CI workflow:

1. Builds the production Dockerfile with `docker build --pull`.
2. Generates a CycloneDX JSON SBOM using Syft.
3. Scans the built image using Trivy for HIGH and CRITICAL vulnerabilities.
4. Uploads the SBOM and raw Trivy JSON report even when the scan step fails.

The scanner gate uses `--severity HIGH,CRITICAL --exit-code 1`. No CVE suppression or `--ignore-unfixed` exception is configured. A finding without a vendor fixed version therefore remains visible and blocks the image gate. The generated SBOM is a separate artifact from the vulnerability report.

The Python dependency audit (`pip-audit --skip-editable`) is a different control. A clean Python-package audit does not establish that the operating-system packages in the container are free of vulnerabilities.

## Current scan evidence

Workflow run #875, commit `cf6740aa3259870677071fcfc35c2bd99984191c`:

https://github.com/delulu-Subh/FraudLens/actions/runs/53204283010

- Image build: passed.
- CycloneDX SBOM generation: passed.
- Trivy scan: failed.
- Base OS identified by Trivy: Debian 13.8 (Trixie).
- Distinct HIGH CVEs: 17.
- CRITICAL CVEs: 0.
- Trivy package-level HIGH finding records: 54.
- Trivy reported no `FixedVersion` for these 17 CVEs in the scanned image.

Affected package families include ncurses, SQLite, glibc, systemd/udev, libacl, util-linux, dpkg and perl-base. Multiple CVEs map to several binary packages from the same source package, so 54 package records are not 54 distinct CVEs.

| CVE | Affected package family in the image |
|---|---|
| CVE-2025-69720 | ncurses |
| CVE-2026-119373 | SQLite |
| CVE-2026-119374 | SQLite |
| CVE-2026-119379 | SQLite |
| CVE-2026-119586 | SQLite |
| CVE-2026-146838 | glibc |
| CVE-2026-154739 | SQLite |
| CVE-2026-154740 | SQLite |
| CVE-2026-159452 | SQLite |
| CVE-2026-16742 | systemd / libudev |
| CVE-2026-54369 | libacl |
| CVE-2026-76642 | util-linux |
| CVE-2026-78408 | util-linux |
| CVE-2026-78409 | util-linux |
| CVE-2026-78410 | util-linux |
| CVE-2026-91094 | dpkg |
| CVE-2026-9538 | perl-base |

The installed package versions and the full package/CVE mapping are preserved in the workflow artifact `fraudlens-container-security` (artifact ID `18427752038`). The artifact contains both the CycloneDX SBOM and raw Trivy JSON.

Severity and applicability need contextual review. Trivy's HIGH classification is not a substitute for reviewing the Debian package status, code path, attack preconditions, container capabilities, and actual runtime configuration. For example, the Debian tracker records some Trixie issues as vulnerable while marking them no-DSA/minor; it records the cited SQLite and glibc issues against the scanned Trixie package versions. See the [Debian tracker for CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838), [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369), [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) and [SQLite source-package status](https://security-tracker.debian.org/tracker/source-package/sqlite3).

## Required remediation and release disposition

1. Rebuild from an updated, supported base image after Debian publishes fixed package versions, or select an alternative supported base only after proving the FraudLens dependency stack and container scan on that base.
2. Preserve the complete SBOM and raw scanner report for each candidate image.
3. Review each finding against the official Debian tracker, upstream advisory and actual runtime attack surface. A no-DSA or low-exploitability assessment must be explicit and approved by the security owner; it must not be inferred from the absence of a fixed version.
4. Keep the current strict CI gate until every HIGH/CRITICAL item is fixed or has a documented, owner-approved time-bounded exception. No exception has been approved in this repository.
5. Re-run the image scan after each base-image or dependency change and retain the new SBOM/report.

Do not convert this gate into a green result by silently ignoring unfixable findings. The latest image is **not cleared for production release** while the 17 HIGH Trivy findings remain unresolved or unaccepted.
