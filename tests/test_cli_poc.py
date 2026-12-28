"""Exercise two CRA release archives, watchdog findings, and OpenVEX suppression."""

from __future__ import annotations

import base64
import json
import subprocess
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from cra_box import cli
from cra_box.cli import app
from cra_box.vex import VexError, add_vex_statement, load_vex_index, verify_audit_log
from cra_box.watchdog import load_kev_catalog, load_osv_bundle

CVE = "CVE-2020-11651"
PURL = "pkg:pypi/salt@3000.1"
SUPPLIER = "Acme GmbH <sec@acme.eu>"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _invoke(runner: CliRunner, *args: str, expected: int = 0) -> str:
    result = runner.invoke(app, list(args))
    assert result.exit_code == expected, (result.output, result.exception)
    return result.output


def test_two_release_cra_evidence_poc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CRA_BOX_LICENSE_PUBLIC_KEY", raising=False)
    repo = tmp_path / "acme-gateway"
    repo.mkdir()
    _git(repo, "init")
    commits = {}
    for tag, salt_version in (("v1.0.0", "3000.1"), ("v1.1.0", "3000.2")):
        (repo / "requirements.txt").write_text(f"salt=={salt_version}\n", encoding="utf-8")
        _git(repo, "add", "requirements.txt")
        _git(
            repo, "-c", "user.name=Acme", "-c", "user.email=sec@acme.eu",
            "-c", "commit.gpgsign=false", "commit", "-m", tag,
        )
        _git(repo, "tag", tag)
        commits[tag] = _git(repo, "rev-parse", "HEAD")

    kev_file = tmp_path / "kev.json"
    osv_file = tmp_path / "osv.json"
    _write_json(kev_file, {"vulnerabilities": [{"cveID": CVE}]})
    _write_json(osv_file, [{
        "id": "OSV-POC-1",
        "aliases": [CVE],
        "summary": "Salt before 3000.2",
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "salt", "purl": "pkg:pypi/salt"},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "3000"}, {"fixed": "3000.2"}],
            }],
        }],
    }])

    runner = CliRunner()
    archive = tmp_path / "archive"
    release_args = ("--dir", str(repo), "--supplier", SUPPLIER, "--archive-dir", str(archive))
    _git(repo, "checkout", "v1.0.0")
    _invoke(runner, "build", "--tag", "v1.0.0", *release_args)
    first_sbom = archive / "v1.0.0.cdx.json"
    validation = _invoke(runner, "validate", str(first_sbom), "--format", "json")
    assert json.loads(validation)["valid"] is True
    sbom = json.loads(first_sbom.read_text(encoding="utf-8"))
    assert sbom["specVersion"] == "1.6"
    assert "vulnerabilities" not in sbom

    _git(repo, "checkout", "v1.1.0")
    _invoke(runner, "build", "--tag", "v1.1.0", *release_args)
    entries = json.loads((archive / "manifest.json").read_text(encoding="utf-8"))["releases"]
    assert {entry["tag"]: entry["commit_sha"] for entry in entries} == commits
    for entry in entries:
        created = datetime.fromisoformat(entry["created_at"])
        assert datetime.fromisoformat(entry["retention_until"]).year == created.year + 10

    drafts = tmp_path / "drafts"
    watch_args = (
        "watch", "--archive", str(archive), "--kev-file", str(kev_file), "--osv-file",
        str(osv_file), "--format", "json",
    )
    result = _invoke(runner, *watch_args, "--drafts-dir", str(drafts), expected=1)
    report = json.loads(result)
    assert report["releases_scanned"] == 2
    (finding,) = report["active_findings"]
    assert finding["release_tag"] == "v1.0.0"
    assert finding["cve_id"] == CVE
    assert finding["purl"] == PURL
    assert finding["in_kev"] is True
    nonblocking = _invoke(runner, *watch_args, "--no-fail-on-findings")
    (nonblocking_finding,) = json.loads(nonblocking)["active_findings"]
    assert nonblocking_finding["release_tag"] == "v1.0.0"
    assert nonblocking_finding["cve_id"] == CVE
    (warning_path,) = report["enisa_drafts"]
    (notice_path,) = report["user_notice_drafts"]
    assert Path(warning_path).parent == Path(notice_path).parent == drafts
    warning = Path(warning_path).read_text(encoding="utf-8")
    notice = Path(notice_path).read_text(encoding="utf-8")
    assert "Early Warning (24h)" in warning
    assert "Art. 14(8)" in notice
    for draft in (warning, notice):
        assert CVE in draft and "v1.0.0" in draft
        assert "v1.1.0" not in draft

    vex_dir = tmp_path / "vex"
    vex_path = vex_dir / "v1.0.0.vex.json"
    audit = tmp_path / "audit.jsonl"
    _invoke(
        runner, "vex-add", str(vex_path), "--vuln", CVE, "--product", PURL,
        "--status", "not_affected", "--justification", "vulnerable_code_not_in_execute_path",
        "--audit-log", str(audit),
    )
    vex = json.loads(vex_path.read_text(encoding="utf-8"))
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert vex["statements"][0]["products"] == [{"@id": PURL}]
    suppressed = json.loads(_invoke(runner, *watch_args, "--vex-dir", str(vex_dir)))
    assert suppressed["active_findings"] == []
    (finding,) = suppressed["suppressed_findings"]
    assert finding["release_tag"] == "v1.0.0"
    assert finding["vex_status"] == "not_affected"

    _invoke(runner, "archive-verify", str(archive))
    docs = tmp_path / "docs"
    _invoke(runner, "init-docs", str(docs), "--product", "Acme Gateway", "--supplier", SUPPLIER)
    for name, content in (
        ("SECURITY.md", ("Acme Gateway", "Acme GmbH", "Annex I Part II")),
        (".well-known/security.txt", ("Contact: mailto:sec@acme.eu", "Expires:", "Canonical:",
                                       "Policy:")),
        ("CRA-PRODUCT-CLASSIFICATION.md", ("Default", "Annex III", "Class I", "Class II")),
        ("ENISA-24H-DRILL-RUNBOOK.md", ("24h", "72h", "14d")),
    ):
        document = (docs / name).read_text(encoding="utf-8")
        assert all(text in document for text in content)
    assert len(audit.read_text(encoding="utf-8").splitlines()) == 1
    assert verify_audit_log(audit) == []

    def query_osv(components: list[dict[str, object]]) -> list[dict[str, object]]:
        assert {component["purl"] for component in components} == {
            PURL, "pkg:pypi/salt@3000.2",
        }
        return load_osv_bundle(osv_file)

    monkeypatch.setattr(cli, "fetch_kev_catalog", lambda url: load_kev_catalog(kev_file))
    monkeypatch.setattr(cli, "query_osv_batch", query_osv)
    live = _invoke(
        runner, "watch", "--archive", str(archive), "--kev-only", "--format", "json", expected=1
    )
    assert json.loads(live)["active_findings"][0]["release_tag"] == "v1.0.0"


def test_vex_updates_choose_latest_statement_and_detect_audit_tampering(tmp_path: Path) -> None:
    vex = tmp_path / "a.vex.json"
    audit = tmp_path / "audit.jsonl"
    older = datetime.fromisoformat("2025-01-01T10:00:00-03:00")
    newer = datetime.fromisoformat("2025-01-01T14:00:00Z")
    first = add_vex_statement(
        vex, vuln_id=CVE.lower(), product_purl=PURL, status="fixed",
        audit_log_path=audit, now=older,
    )
    updated = add_vex_statement(
        vex, vuln_id=CVE, product_purl=PURL, status="not_affected",
        impact_statement="The affected functionality is disabled.", audit_log_path=audit, now=newer,
    )
    add_vex_statement(
        tmp_path / "z.json", vuln_id=CVE, product_purl=PURL,
        status="under_investigation", now=older,
    )
    assert first["@id"] == updated["@id"]
    assert updated["version"] == 2
    assert load_vex_index([tmp_path]) == {(CVE, PURL): "not_affected"}
    assert verify_audit_log(audit) == []
    previous, current = [json.loads(line) for line in audit.read_text().splitlines()]
    assert current["prev_hash"] == previous["entry_hash"]

    document = vex.read_bytes()
    audit.write_text(audit.read_text().replace('"fixed"', '"affected"'), encoding="utf-8")
    assert any("entry_hash mismatch" in error for error in verify_audit_log(audit))
    with pytest.raises(VexError, match="Invalid audit log"):
        add_vex_statement(vex, vuln_id=CVE, product_purl=PURL, status="fixed", audit_log_path=audit)
    assert vex.read_bytes() == document


def test_vex_and_docs_reject_symlink_destinations(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(VexError, match="Refusing symlink"):
        add_vex_statement(link / "new.json", vuln_id=CVE, product_purl=PURL, status="fixed")
    with pytest.raises(VexError, match="requires a justification"):
        add_vex_statement(
            tmp_path / "new.json", vuln_id=CVE, product_purl=PURL, status="not_affected"
        )
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / ".well-known").symlink_to(target, target_is_directory=True)
    result = _invoke(
        CliRunner(), "init-docs", str(docs), "--product", "Acme Gateway", "--supplier", SUPPLIER,
        expected=2,
    )
    assert "Refusing symlink" in result
    assert not list(target.iterdir())
    assert not (docs / "SECURITY.md").exists()


def test_cli_validation_exit_codes_and_offline_license(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    monkeypatch.delenv("CRA_BOX_LICENSE_PUBLIC_KEY", raising=False)
    invalid = tmp_path / "invalid.json"
    _write_json(invalid, {})
    result = _invoke(runner, "validate", str(invalid), "--format", "json", expected=1)
    assert json.loads(result)["valid"] is False
    invalid.write_text("{", encoding="utf-8")
    report = json.loads(_invoke(runner, "validate", str(invalid), "--format", "json", expected=2))
    assert report["issues"][0]["code"] == "BSI-JSON"

    key = Ed25519PrivateKey.generate()
    payload = b'{"email":"sec@acme.eu","tier":"pro","issued_at":"2025-01-01T00:00:00Z"}'
    public_key = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).decode()
    signature = key.sign(payload)
    token = ".".join(base64.urlsafe_b64encode(part).decode() for part in (payload, signature))
    monkeypatch.setenv("CRA_BOX_LICENSE_PUBLIC_KEY", public_key)
    monkeypatch.setenv("CRA_BOX_LICENSE_KEY", "invalid")
    assert "license token format" in _invoke(runner, "version", expected=2)
    _invoke(runner, "--license-key", token, "version")
    monkeypatch.setenv("CRA_BOX_LICENSE_KEY", token)
    _invoke(runner, "version")
