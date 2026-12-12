# Changelog

## Unreleased

### Changed
- The npm package is published as `@breaktroughf1/dpdpward` under the Breaktroughf1 npm organization (`npx @breaktroughf1/dpdpward`). The command it installs is still `dpdpward`; the PyPI, Homebrew, Go and container names are unchanged.

### Security
- Built with Go 1.27.5, which fixes standard-library vulnerabilities in net/http and encoding/json (including GO-2026-7038 and GO-2026-7049) that govulncheck reports as reachable from Go 1.27.4.

## v0.1.0 — 2026-11-27

- Built with Go 1.27.4. Go 1.24.7, used before, has standard-library vulnerabilities (net/http, crypto/tls, crypto/x509, html/template) that govulncheck reports as reachable. CI now runs govulncheck on every change.

First release.

- **Data map:** personal data fields found in SQL DDL, Prisma, Django, SQLAlchemy/SQLModel, Laravel migrations, Rails, TypeORM, Sequelize, Drizzle, Mongoose, JPA/Hibernate (Java and Kotlin), EF Core (C#) and Go structs with persistence tags. Indian identifiers (Aadhaar, PAN, UPI, ABHA, GSTIN, IFSC, voter ID, driving licence), contact, financial, health, biometric and children's-data indicators.
- **Identifier values in files:** Aadhaar numbers (Verhoeff-valid), PANs, GSTINs (checksum-valid) and UPI IDs in code, fixtures, logs and config, always redacted in output.
- **dpdpward.yaml:** purposes, lawful basis, retention, processors, transfers, children's consent mechanism, safeguard attestations and reasoned ignores. Strict parsing: unknown keys are errors. `init` writes a starter file from the scan.
- **ROPA** (Markdown, CSV, JSON), **Rule 6 safeguards evidence** from Terraform (AWS, plus core GCP and Azure checks) and attestations, with a fail-safe status model (pass, partial, fail, unknown) and `evidence --check`.
- **Breach clock:** CERT-In 6-hour and DPDP Rules 2025 Rule 7 deadlines, with contacts and the personal data in scope.
- Consent evidence (DP016, s.6(10)) and Significant Data Fiduciary duties (DP017, s.10).
- 17 rules; Markdown, JSON, SARIF and CSV output; stable fingerprints; `baseline` / `scan --baseline` to fail CI on new personal data.
- `demo` command (built-in fictional app) and a self-contained HTML report (data map, safeguards, ROPA, findings) for auditors and leadership.
- CI recipes for GitLab, Bitbucket, Jenkins and Azure DevOps.
- Composite GitHub Action; CI with race tests, an 80% coverage gate, fuzzing, a self-scan and launcher tests; signed reproducible releases with npm, PyPI, GHCR and Homebrew distribution.
