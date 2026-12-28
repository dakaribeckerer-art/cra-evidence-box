# Changelog

All notable changes to `cra-evidence-box` are documented here.

## [0.1.0] - 2026-12-28

### Added
- CycloneDX 1.6 SBOM builder/post-processor supporting built-in Python/Node manifest discovery, external Syft/Trivy input, SHA-512 artifact/component hashing, `metadata.manufacturer`, `compositions`, and `bsi:component:*` properties.
- Strict BSI TR-03183-2 v2.1.0 validator enforcing all mandatory fields and forbidding embedded `vulnerabilities` blocks inside the SBOM.
- EU CRA Art. 13(13) 10-year release archiver (`manifest.json` with SHA-256 + SHA-512 digests and integrity verifier `archive-verify`).
- Multi-release CISA KEV + OSV Watchdog (`watch`) computing statutory 24h Early Warning, 72h Notification, and 14d Final Report deadlines and generating ENISA SRP + Art. 14(8) user notice drafts.
- OpenVEX v0.2.0 statement CLI (`vex-add`) with mandatory `not_affected` justification enforcement and SHA-256 hash-chained JSONL audit log.
- Editable EU CRA governance template pack (`init-docs`: `SECURITY.md`, `.well-known/security.txt`, `CRA-PRODUCT-CLASSIFICATION.md`, `ENISA-24H-DRILL-RUNBOOK.md`).
- Composite Python 3.12 GitHub Action (`action.yml`) for `release` and daily cron `watch` modes, plus offline Ed25519 Pro license verification.
