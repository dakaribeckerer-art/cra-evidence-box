"""Verify release retention, offline vulnerability matching, and CRA drafts."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from cra_box.archive import (
    ArchiveError,
    archive_release,
    load_archive_manifest,
    sanitize_tag_filename,
    verify_archive_integrity,
)
from cra_box.models import SupplierInfo
from cra_box.sbom import build_cyclonedx_sbom
from cra_box.watchdog import (
    fetch_kev_catalog,
    load_kev_catalog,
    load_osv_bundle,
    match_component_osv,
    query_osv_batch,
    watch_archive,
)

CVE = "CVE-2099-12345"
PURL = "pkg:pypi/requests@2.31.0"
NOW = datetime.fromisoformat("2028-02-29T01:23:45+05:00")
KEV = {"dateAdded": "2028-01-03", "dueDate": "2028-01-24", "shortDescription": "Test KEV entry"}
OSV: dict[str, object] = {
    "id": "OSV-test-1",
    "aliases": [CVE],
    "summary": "Synthetic requests advisory",
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "requests", "purl": "pkg:pypi/requests"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
    }],
}


@pytest.fixture
def archive(tmp_path: Path) -> Path:
    directory = tmp_path / "archive"
    for tag, commit, version in (
        ("v1.0.0", "abc123", "2.31.0"),
        ("v1.1.0", "def456", "2.32.0"),
    ):
        (tmp_path / "requirements.txt").write_text(f"requests=={version}\n", encoding="utf-8")
        sbom = build_cyclonedx_sbom(
            tmp_path, tag=tag, supplier=SupplierInfo("Example Supplier"), commit_sha=commit,
        )
        archive_release(directory, tag=tag, commit_sha=commit, sbom=sbom, now=NOW)
    return directory


def test_watchdog_flags_only_vulnerable_release_and_writes_drafts(
    archive: Path, tmp_path: Path,
) -> None:
    kev_file = tmp_path / "kev.json"
    kev_file.write_text(json.dumps({"vulnerabilities": [{"cveID": CVE, **KEV}]}), encoding="utf-8")
    osv_file = tmp_path / "osv.json"
    osv_file.write_text(json.dumps([OSV]), encoding="utf-8")
    with patch("httpx.get", side_effect=AssertionError("network call in offline mode")), patch(
        "httpx.post", side_effect=AssertionError("network call in offline mode"),
    ):
        report = watch_archive(
            archive, kev_catalog=load_kev_catalog(kev_file), osv_records=load_osv_bundle(osv_file),
            drafts_dir=tmp_path / "drafts", now=NOW, kev_only=True,
        )

    assert report.checked_at == "2028-02-28T20:23:45Z"
    assert report.releases_scanned == 2
    (finding,) = report.active_findings
    assert finding.release_tag == "v1.0.0"
    assert finding.commit_sha == "abc123"
    assert finding.purl == PURL
    assert finding.cve_id == CVE
    assert finding.in_kev
    assert finding.kev_date_added == KEV["dateAdded"]
    assert finding.kev_due_date == KEV["dueDate"]
    assert finding.early_warning_deadline == "2028-02-29T20:23:45Z"
    assert finding.notification_deadline == "2028-03-02T20:23:45Z"
    assert finding.final_report_deadline == "2028-03-13T20:23:45Z"
    assert report.suppressed_findings == ()

    (warning_path,) = report.enisa_drafts
    (notice_path,) = report.user_notice_drafts
    warning = Path(warning_path).read_text(encoding="utf-8")
    notice = Path(notice_path).read_text(encoding="utf-8")
    for text in (
        "ENISA SRP", "Art. 14(2)(a)", "24h", "72h", "14d", "Example Supplier",
        "v1.0.0", "abc123", PURL, CVE, "Listed in CISA KEV",
        finding.early_warning_deadline, finding.notification_deadline,
        finding.final_report_deadline,
    ):
        assert text in warning
    for text in ("Art. 14(8)", "Example Supplier", "v1.0.0", CVE, "What users should do"):
        assert text in notice
    assert "v1.1.0" not in warning + notice


@pytest.mark.parametrize(("key", "status"), [(PURL, "not_affected"), ("requests", "fixed")])
def test_vex_suppresses_findings(archive: Path, tmp_path: Path, key: str, status: str) -> None:
    drafts = tmp_path / "drafts"
    report = watch_archive(
        archive, kev_catalog={CVE: KEV}, osv_records=[OSV],
        vex_index={(CVE, key): status}, drafts_dir=drafts, now=NOW,
    )
    assert report.active_findings == ()
    (finding,) = report.suppressed_findings
    assert finding.release_tag == "v1.0.0"
    assert finding.vex_status == status
    assert finding.suppressed_by_vex
    assert report.enisa_drafts == report.user_notice_drafts == ()
    assert not drafts.exists()


def test_manifest_upsert_and_supported_filter(archive: Path) -> None:
    original, patched = load_archive_manifest(archive)
    assert original.created_at == "2028-02-28T20:23:45Z"
    assert original.retention_until == "2038-02-28T20:23:45Z"
    path = archive / original.sbom_path
    content = path.read_bytes()
    assert original.sbom_sha256 == hashlib.sha256(content).hexdigest()
    assert original.sbom_sha512 == hashlib.sha512(content).hexdigest()
    replacement = archive_release(
        archive, tag=original.tag, commit_sha=original.commit_sha, sbom=json.loads(content),
        supported=False, now=datetime.fromisoformat("2028-02-29T09:30:00Z"),
    )
    assert replacement.retention_until == "2038-02-28T09:30:00Z"
    assert path.read_bytes() == content
    assert load_archive_manifest(archive) == [replacement, patched]
    report = watch_archive(archive, kev_catalog={}, osv_records=[OSV])
    assert report.releases_scanned == 1
    assert report.active_findings == ()
    report = watch_archive(archive, kev_catalog={}, osv_records=[OSV], supported_only=False)
    assert report.releases_scanned == 2
    (finding,) = report.active_findings
    assert finding.release_tag == original.tag
    assert not finding.in_kev
    assert not watch_archive(
        archive, kev_catalog={}, osv_records=[OSV], supported_only=False, kev_only=True,
    ).active_findings


def test_archive_integrity_reports_tampering_missing_files_and_symlinks(
    archive: Path, tmp_path: Path,
) -> None:
    assert verify_archive_integrity(archive) == []
    path = archive / "v1.0.0.cdx.json"
    path.write_bytes(path.read_bytes() + b"\n")
    errors = verify_archive_integrity(archive)
    assert len(errors) == 2
    assert any("v1.0.0" in error and "SHA-256 mismatch" in error for error in errors)
    assert any("v1.0.0" in error and "SHA-512 mismatch" in error for error in errors)
    path.unlink()
    assert any("Missing" in error for error in verify_archive_integrity(archive))

    outside = tmp_path / "outside.json"
    outside.write_bytes(b"{}")
    path.symlink_to(outside)
    assert any("symlink" in error for error in verify_archive_integrity(archive))
    with pytest.raises(ArchiveError, match="symlink"):
        archive_release(archive, tag="v1.0.0", commit_sha="abc123", sbom={})
    assert outside.read_bytes() == b"{}"


@pytest.mark.parametrize("tag", ["", "../escape", "v1..0", "v1/escape", r"v1\escape", "v1\x7f"])
def test_archive_rejects_unsafe_tags(tmp_path: Path, tag: str) -> None:
    assert sanitize_tag_filename("v1.0.0") == "v1.0.0.cdx.json"
    archive_dir = tmp_path / "archive"
    with pytest.raises(ArchiveError, match="Unsafe release tag"):
        archive_release(archive_dir, tag=tag, commit_sha="abc123", sbom={})
    assert not archive_dir.exists()


def test_writes_refuse_symlinked_directories_and_draft_files(
    archive: Path, tmp_path: Path,
) -> None:
    link = tmp_path / "link"
    link.symlink_to(archive, target_is_directory=True)
    with pytest.raises(ArchiveError, match="symlink"):
        archive_release(link / "subdir", tag="v2.0.0", commit_sha="def456", sbom={})
    with pytest.raises(ArchiveError, match="symlink"):
        watch_archive(archive, kev_catalog={}, osv_records=[OSV], drafts_dir=link / "drafts")
    assert not (archive / "subdir").exists()
    assert not (archive / "drafts").exists()

    drafts = tmp_path / "drafts"
    (warning,) = watch_archive(
        archive, kev_catalog={}, osv_records=[OSV], drafts_dir=drafts,
    ).enisa_drafts
    warning_path = Path(warning)
    warning_path.unlink()
    warning_path.symlink_to(tmp_path / "missing.md")
    with pytest.raises(ArchiveError, match="symlink"):
        watch_archive(archive, kev_catalog={}, osv_records=[OSV], drafts_dir=drafts)
    assert not (tmp_path / "missing.md").exists()


def test_osv_matches_explicit_versions_and_semver_intervals() -> None:
    component: dict[str, object] = {"ecosystem": "npm", "package_name": "@example/app"}
    record: dict[str, object] = {
        "affected": [{
            "package": {"ecosystem": "npm", "name": "@example/app"},
            "versions": ["0.9.0"],
            "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "1.0.0-beta.2"}, {"fixed": "1.0.0"},
                {"introduced": "1.2.0"}, {"fixed": "1.2.5"},
            ]}],
        }],
    }
    for version in ("0.9.0", "1.0.0-beta.11", "1.2.0", "1.2.3"):
        assert match_component_osv({**component, "version": version}, [record]) == [record]
    for version in ("1.0.0-beta.1", "1.0.0", "1.1.0", "1.2.5"):
        assert match_component_osv({**component, "version": version}, [record]) == []
    direct: dict[str, object] = {
        "affected": [{"package": {"purl": "pkg:npm/%40example/app@1.2.3"}}],
    }
    assert match_component_osv({"purl": "pkg:npm/@example/app@1.2.3?test=1"}, [direct]) == [direct]
    assert match_component_osv({"purl": "pkg:npm/@example/app@1.2.4"}, [direct]) == []


def test_online_loaders_use_explicit_timeout_and_expand_osv_ids(tmp_path: Path) -> None:
    kev_url = "https://example.test/kev.json"
    query_url = "https://example.test/v1/querybatch"
    details_url = "https://example.test/v1/vulns/OSV-test-1"
    kev_file = tmp_path / "kev.json"
    kev_file.write_text(json.dumps({CVE: KEV}), encoding="utf-8")
    assert load_kev_catalog(kev_file) == {CVE: KEV}

    kev = httpx.Response(200, json={CVE: KEV}, request=httpx.Request("GET", kev_url))
    batch = httpx.Response(
        200, json={"results": [{"vulns": [{"id": "OSV-test-1"}]}]},
        request=httpx.Request("POST", query_url),
    )
    details = httpx.Response(200, json=OSV, request=httpx.Request("GET", details_url))
    with patch("httpx.get", side_effect=[kev, details]) as get, patch(
        "httpx.post", return_value=batch,
    ) as post:
        assert fetch_kev_catalog(kev_url, timeout=3) == {CVE: KEV}
        assert query_osv_batch([{"purl": PURL}], api_url=query_url, timeout=4) == [OSV]
    assert get.call_args_list[0].args == (kev_url,)
    assert get.call_args_list[0].kwargs == {"timeout": 3}
    assert str(get.call_args_list[1].args[0]) == details_url
    assert get.call_args_list[1].kwargs == {"timeout": 4}
    post.assert_called_once_with(
        query_url,
        json={"queries": [{"package": {"purl": "pkg:pypi/requests"}, "version": "2.31.0"}]},
        timeout=4,
    )
