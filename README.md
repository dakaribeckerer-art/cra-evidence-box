# CRA-Evidence-in-a-Box (`cra-box`)

**Local-first EU Cyber Resilience Act (CRA) compliance toolkit: CycloneDX 1.6 / BSI TR-03183-2 v2.1.0 SBOMs, 10-year release archiving, OpenVEX v0.2.0, and 24-hour ENISA Art. 14 KEV/OSV Watchdog.**

![CRA-Evidence-in-a-Box Demo](assets/demo.gif)

## Capabilities

1. **BSI TR-03183-2 v2.1.0 CycloneDX 1.6 SBOM Builder & Validator (`build` / `validate`):**
   - Generates or enriches CycloneDX 1.6 JSON from local manifests (`requirements.txt`, `pyproject.toml`, `package-lock.json`) or optional `syft` / `trivy` SBOM input.
   - Populates `metadata.manufacturer`, `metadata.timestamp`, `purl`, `licenses`, `SHA-512` digests, `compositions`, and `bsi:component:{filename,executable,archive,structured}` properties.
   - Strictly strips and forbids embedded `vulnerabilities` inside the SBOM (BSI TR-03183-2 separates vulnerability status into OpenVEX).
2. **10-Year Release Archiver (`archive-verify`):**
   - Indexes every shipped release by `git_tag` + `commit_sha` + `SHA-256`/`SHA-512` manifest with 10-year retention metadata (EU CRA Art. 13(13)) and tamper detection.
3. **24h ENISA Art. 14 KEV/OSV Watchdog (`watch`):**
   - Scans *all supported historical releases* in the archive against CISA KEV and OSV (offline JSON bundles or live APIs).
   - Flags actively exploited CVEs only on affected shipped releases, computes statutory **24h / 72h / 14d** deadlines, and generates pre-filled **ENISA SRP Early Warning** and **Art. 14(8) Affected User Notification** drafts.
4. **OpenVEX CLI + Hash-Chained Audit Log (`vex-add`) & CRA Policy Pack (`init-docs`):**
   - Records `not_affected` statements with required OpenVEX justifications (`component_not_present`, `vulnerable_code_not_in_execute_path`, etc.) and appends SHA-256 chained audit logs.
   - Scaffolds editable `SECURITY.md`, `.well-known/security.txt`, `CRA-PRODUCT-CLASSIFICATION.md`, and `ENISA-24H-DRILL-RUNBOOK.md`.

## Quickstart

```bash
# Run directly with uvx
uvx --from git+https://github.com/dakaribeckerer-art/cra-evidence-box.git cra-box --help

# Or install locally
pip install cra-evidence-box
```

### Build, Validate, Archive & Watch Across Releases

```bash
# 1. Build CycloneDX 1.6 SBOM, validate BSI TR-03183-2 v2.1.0, and archive
cra-box build --dir . --tag v1.0.0 --supplier "Acme GmbH <sec@acme.eu>" --archive-dir ./sbom-archive

# 2. Independently validate SBOM compliance
cra-box validate ./sbom-archive/v1.0.0.cdx.json

# 3. Verify 10-year archive SHA-256/SHA-512 integrity
cra-box archive-verify ./sbom-archive

# 4. Run Art. 14 KEV/OSV Watchdog across all supported archived releases
cra-box watch --archive ./sbom-archive --kev-file kev.json --osv-file osv.json --drafts-dir ./cra-drafts

# 5. Record OpenVEX triage decision with hash-chained audit trail
cra-box vex-add ./vex/v1.0.0.vex.json \
  --vuln CVE-2024-35195 \
  --product "pkg:pypi/requests@2.31.0" \
  --status not_affected \
  --justification vulnerable_code_not_in_execute_path \
  --audit-log ./vex/audit.jsonl

# 6. Generate CRA compliance & 24h drill documentation pack
cra-box init-docs ./docs/cra --product "Acme Edge Gateway" --supplier "Acme GmbH <sec@acme.eu>" --product-class class-i
```

## GitHub Actions Usage

```yaml
# On release tags: build + validate + archive
- uses: dakaribeckerer-art/cra-evidence-box@v0.1.0
  with:
    mode: release
    tag: ${{ github.ref_name }}
    supplier: "Acme GmbH <sec@acme.eu>"
    archive-dir: sbom-archive

# On daily cron: Art. 14 KEV/OSV Watchdog across archived releases
- uses: dakaribeckerer-art/cra-evidence-box@v0.1.0
  with:
    mode: watch
    archive-dir: sbom-archive
    vex-dir: vex
    drafts-dir: cra-drafts
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Valid SBOM / intact archive / no active unmitigated KEV/OSV findings |
| `1` | BSI validation error or active KEV/OSV alert requiring Art. 14 action |
| `2` | Configuration, missing archive, malformed JSON, symlink refusal, or license error |

## Privacy & Offline Licensing

- **100% Local-First:** Source code, manifests, SBOMs, and VEX files stay inside your repository or CI runner. Live KEV/OSV queries are optional and can be replaced with local JSON feeds.
- **Offline Ed25519 Pro Keys:** when `CRA_BOX_LICENSE_PUBLIC_KEY` is configured, `--license-key` / `CRA_BOX_LICENSE_KEY` is verified offline using Ed25519.

## License

MIT
