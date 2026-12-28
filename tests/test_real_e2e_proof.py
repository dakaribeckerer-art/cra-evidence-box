"""Real-world E2E proof: cra-box build contact flags/discovery -> archive -> watch -> OpenVEX."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def test_full_cra_lifecycle_with_supplier_url_and_manifest_discovery(tmp_path: Path) -> None:
    cli_bin = Path(__file__).resolve().parents[1] / ".venv" / "bin" / "cra-box"

    # Case 1: Auto-discover manufacturer URL from pyproject.toml when --supplier has plain name
    proj = tmp_path / "demo_pkg"
    proj.mkdir()
    (proj / "pyproject.toml").write_text(
        '[project]\n'
        'name = "demo-pkg"\n'
        'version = "1.2.0"\n'
        'dependencies = ["requests==2.31.0"]\n'
        '[project.urls]\n'
        'Homepage = "https://acme-security.example/demo-pkg"\n',
        encoding="utf-8",
    )
    archive = tmp_path / "archive"
    r_build = subprocess.run(
        [
            str(cli_bin),
            "build",
            "--dir",
            str(proj),
            "--tag",
            "v1.2.0",
            "--supplier",
            "Acme Security GmbH",
            "--commit-sha",
            "a" * 40,
            "--archive-dir",
            str(archive),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r_build.returncode == 0, r_build.stderr + r_build.stdout
    built = json.loads(r_build.stdout)
    assert built["validation"]["valid"] is True

    # Case 2: Explicit --supplier-url on a bare requirements.txt directory
    bare = tmp_path / "bare_pkg"
    bare.mkdir()
    (bare / "requirements.txt").write_text("urllib3==2.0.7\n", encoding="utf-8")
    r_build2 = subprocess.run(
        [
            str(cli_bin),
            "build",
            "--dir",
            str(bare),
            "--tag",
            "v1.2.1",
            "--supplier",
            "Acme Security GmbH",
            "--supplier-url",
            "https://acme-security.example",
            "--commit-sha",
            "b" * 40,
            "--archive-dir",
            str(archive),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r_build2.returncode == 0, r_build2.stderr + r_build2.stdout

    # Verify 10-year SHA-256 + SHA-512 archive integrity
    r_ver = subprocess.run(
        [str(cli_bin), "archive-verify", str(archive), "--format", "json"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert r_ver.returncode == 0
    assert json.loads(r_ver.stdout)["valid"] is True

    # Watchdog with KEV + OSV -> generates ENISA Art. 14 24h drafts, then suppress via OpenVEX
    kev_file = tmp_path / "kev.json"
    osv_file = tmp_path / "osv.json"
    drafts = tmp_path / "drafts"
    vex_dir = tmp_path / "vex"
    vex_dir.mkdir()
    kev_file.write_text(
        json.dumps({
            "vulnerabilities": [{
                "cveID": "CVE-2023-45803",
                "dateAdded": "2024-01-10",
                "dueDate": "2024-01-31",
                "shortDescription": "urllib3 redirect body stripping issue",
            }]
        }),
        encoding="utf-8",
    )
    osv_file.write_text(
        json.dumps([{
            "id": "GHSA-g4mx-q9vg-27p4",
            "aliases": ["CVE-2023-45803"],
            "summary": "urllib3 request body not stripped on redirect",
            "affected": [{
                "package": {
                    "ecosystem": "PyPI",
                    "name": "urllib3",
                    "purl": "pkg:pypi/urllib3",
                },
                "versions": ["2.0.7"],
            }],
        }]),
        encoding="utf-8",
    )

    r_watch1 = subprocess.run(
        [
            str(cli_bin),
            "watch",
            "--archive",
            str(archive),
            "--kev-file",
            str(kev_file),
            "--osv-file",
            str(osv_file),
            "--drafts-dir",
            str(drafts),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert r_watch1.returncode == 1
    w1 = json.loads(r_watch1.stdout)
    assert len(w1["active_findings"]) == 1
    assert len(w1["enisa_drafts"]) == 1

    vex_file = vex_dir / "mitigations.openvex.json"
    audit_log = tmp_path / "vex_audit.jsonl"
    r_vex = subprocess.run(
        [
            str(cli_bin),
            "vex-add",
            str(vex_file),
            "--vuln",
            "CVE-2023-45803",
            "--product",
            "pkg:pypi/urllib3@2.0.7",
            "--status",
            "not_affected",
            "--justification",
            "vulnerable_code_not_in_execute_path",
            "--audit-log",
            str(audit_log),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert r_vex.returncode == 0, r_vex.stderr

    r_watch2 = subprocess.run(
        [
            str(cli_bin),
            "watch",
            "--archive",
            str(archive),
            "--kev-file",
            str(kev_file),
            "--osv-file",
            str(osv_file),
            "--vex-dir",
            str(vex_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert r_watch2.returncode == 0, r_watch2.stderr + r_watch2.stdout
    w2 = json.loads(r_watch2.stdout)
    assert len(w2["active_findings"]) == 0
    assert len(w2["suppressed_findings"]) == 1
