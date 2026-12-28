"""Match archived release components against KEV and OSV and draft CRA notices."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import cast
from urllib.parse import quote, unquote

import httpx

from .archive import (
    ArchiveError,
    _archive_lock,
    _as_utc,
    _iso_utc,
    _load_manifest,
    _read_file,
    _reject_symlinks,
    _write_atomic,
)
from .models import ArchiveReleaseEntry, WatchFinding, WatchReport

_Object = dict[str, object]
_KevCatalog = dict[str, dict[str, str]]
_VexIndex = dict[tuple[str, str], str]
_VersionKey = tuple[tuple[int, ...], bool, tuple[tuple[bool, int | str], ...]]
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]+", re.IGNORECASE | re.ASCII)
_VERSION = re.compile(
    r"[vV]?([0-9]+(?:\.[0-9]+)*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_ECOSYSTEMS = {
    "apk": "Alpine",
    "cargo": "crates.io",
    "composer": "Packagist",
    "deb": "Debian",
    "gem": "RubyGems",
    "golang": "Go",
    "hex": "Hex",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "pub": "Pub",
    "pypi": "PyPI",
    "swift": "SwiftURL",
}


def _object(value: object) -> _Object:
    return cast(_Object, value) if isinstance(value, dict) else {}


def _items(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _string(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _parse_kev_catalog(value: object) -> _KevCatalog:
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object for the KEV catalog")
    catalog: _KevCatalog = {}
    if "vulnerabilities" in value:
        records: object = value["vulnerabilities"]
        if not isinstance(records, list):
            raise ValueError("Expected a vulnerabilities list in the KEV catalog")
        entries = ((_string(_object(record).get("cveID")), _object(record)) for record in records)
    else:
        entries = ((cve, _object(record)) for cve, record in _object(value).items())
    for cve, record in entries:
        if _CVE_ID.fullmatch(cve) is None:
            raise ValueError(f"Invalid KEV CVE identifier: {cve!r}")
        catalog[cve.upper()] = {key: item for key, item in record.items() if isinstance(item, str)}
    return catalog


def load_kev_catalog(path: Path) -> _KevCatalog:
    """Load a CISA KEV export or a local mapping keyed by CVE ID."""
    return _parse_kev_catalog(json.loads(path.read_text(encoding="utf-8-sig")))


def load_osv_bundle(path: Path) -> list[_Object]:
    """Load a local JSON list of OSV vulnerability records."""
    records: object = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
        raise ValueError("Expected a list of OSV vulnerability objects")
    return [_object(record) for record in records]


def fetch_kev_catalog(url: str, *, timeout: float = 15.0) -> _KevCatalog:
    """Fetch and parse the KEV catalog on explicit request."""
    response = httpx.get(url, timeout=timeout)
    response.raise_for_status()
    return _parse_kev_catalog(response.json())


def _purl_parts(purl: str) -> tuple[str, str, str]:
    if not purl.startswith("pkg:"):
        return "", "", ""
    package_type, _, path = purl[4:].split("#", 1)[0].split("?", 1)[0].partition("/")
    name, separator, version = path.rpartition("@")
    if not separator or not name or "/" in version:
        name, version = path, ""
    return package_type.lower(), unquote(name), unquote(version)


def _component_identity(component: _Object) -> tuple[str, str, str]:
    package_type, purl_name, purl_version = _purl_parts(_string(component.get("purl")))
    ecosystem = _string(component.get("ecosystem")) or _ECOSYSTEMS.get(package_type, "")
    if package_type == "maven":
        purl_name = purl_name.replace("/", ":")
    name = _string(component.get("package_name")) or purl_name or _string(component.get("name"))
    return ecosystem, name, _string(component.get("version")) or purl_version


def _osv_query(component: _Object) -> _Object:
    ecosystem, name, version = _component_identity(component)
    purl = _string(component.get("purl"))
    if _purl_parts(purl)[1] and version:
        base, _, suffix = purl.split("#", 1)[0].partition("?")
        if _purl_parts(base)[2]:
            base = base.rsplit("@", 1)[0]
        package = {"purl": f"{base}?{suffix}" if suffix else base}
    elif ecosystem and name and version:
        package = {"ecosystem": ecosystem, "name": name}
    else:
        return {}
    return {"package": package, "version": version}


def query_osv_batch(
    components: Sequence[_Object],
    *,
    api_url: str = "https://api.osv.dev/v1/querybatch",
    timeout: float = 15.0,
) -> list[_Object]:
    """Query OSV on explicit request and retrieve each matched vulnerability record."""
    queries = [query for component in components if (query := _osv_query(component))]
    records: dict[str, _Object] = {}
    endpoint = httpx.URL(api_url)
    for start in range(0, len(queries), 1000):
        pending = queries[start : start + 1000]
        while pending:
            response = httpx.post(api_url, json={"queries": pending}, timeout=timeout)
            response.raise_for_status()
            results = _items(_object(response.json()).get("results"))
            for result in results:
                for value in _items(_object(result).get("vulns")):
                    record = _object(value)
                    osv_id = _string(record.get("id"))
                    if not osv_id or osv_id in records:
                        continue
                    if "affected" not in record:
                        # The public batch endpoint returns IDs and modified timestamps only.
                        path = f"{endpoint.path.rsplit('/', 1)[0]}/vulns/{quote(osv_id, safe='')}"
                        url = endpoint.copy_with(path=path, query=None, fragment=None)
                        details = httpx.get(url, timeout=timeout)
                        details.raise_for_status()
                        record = _object(details.json())
                    records[osv_id] = record
            pending = [
                {**query, "page_token": token}
                for result, query in zip(results, pending, strict=True)
                if (token := _string(_object(result).get("next_page_token")))
            ]
    return list(records.values())


def _normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in {"npm", "nuget"} else name


def _version_key(version: str) -> _VersionKey | None:
    match = _VERSION.fullmatch(version)
    if match is None:
        return None
    numbers, prerelease = match.groups(default="")
    release = [int(part) for part in numbers.split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    identifiers = tuple(
        (False, int(part)) if part.isdigit() else (True, part)
        for part in prerelease.split(".") if part
    )
    return tuple(release), not prerelease, identifiers


def _in_range(version: str, value: object) -> bool:
    interval = _object(value)
    key = _version_key(version)
    if key is None or interval.get("type", "SEMVER") not in ("SEMVER", "ECOSYSTEM"):
        return False
    open_range = False
    past_introduction = False
    matched = False
    for value in _items(interval.get("events")):
        event = _object(value)
        if list(event) == ["introduced"] and not open_range:
            version_text = _string(event["introduced"])
            introduced = _version_key(version_text)
            if introduced is None:
                return False
            past_introduction = version_text == "0" or key >= introduced
            open_range = True
        elif list(event) == ["fixed"] and open_range:
            fixed = _version_key(_string(event["fixed"]))
            if fixed is None:
                return False
            matched |= past_introduction and key < fixed
            open_range = False
        else:
            return False
    return matched or (open_range and past_introduction)


def _matches_affected(component: _Object, affected: _Object) -> bool:
    ecosystem, name, version = _component_identity(component)
    if not version:
        return False
    package = _object(affected.get("package"))
    kind, purl_name, _ = _purl_parts(_string(component.get("purl")))
    affected_kind, affected_name, affected_version = _purl_parts(_string(package.get("purl")))
    purl_ecosystem = _ECOSYSTEMS.get(kind, kind).lower()
    purl_match = bool(purl_name and kind == affected_kind) and (
        _normalize_name(purl_ecosystem, purl_name) == _normalize_name(purl_ecosystem, affected_name)
    )
    ecosystem = ecosystem.lower()
    name_match = bool(ecosystem and name) and (
        ecosystem == _string(package.get("ecosystem")).lower()
        and _normalize_name(ecosystem, name)
        == _normalize_name(ecosystem, _string(package.get("name")))
    )
    return (purl_match or name_match) and (
        (purl_match and version == affected_version)
        or version in _items(affected.get("versions"))
        or any(_in_range(version, value) for value in _items(affected.get("ranges")))
    )


def match_component_osv(component: _Object, osv_records: Sequence[_Object]) -> list[_Object]:
    """Return OSV records whose package identity and affected version match."""
    return [
        record for record in osv_records
        if any(
            _matches_affected(component, _object(value)) for value in _items(record.get("affected"))
        )
    ]


def _vulnerabilities(records: Sequence[_Object]) -> Iterator[tuple[str, tuple[str, ...], str]]:
    aliases: dict[str, list[_Object]] = {}
    for record in records:
        osv_id = _string(record.get("id"))
        ids = {
            cve.upper() for value in [osv_id, *_items(record.get("aliases"))]
            if (cve := _string(value)) and _CVE_ID.fullmatch(cve)
        }
        for identifier in ids or ({osv_id} if osv_id else set()):
            aliases.setdefault(identifier, []).append(record)
    for identifier, matching in sorted(aliases.items()):
        osv_ids = {osv_id for item in matching if (osv_id := _string(item.get("id")))}
        summary = next((text for item in matching if (text := _string(item.get("summary")))), "")
        yield identifier, tuple(sorted(osv_ids)), summary


def _findings(
    release: ArchiveReleaseEntry,
    component: _Object,
    *,
    kev_catalog: _KevCatalog,
    osv_records: Sequence[_Object],
    vex_index: _VexIndex,
    kev_only: bool,
    now: datetime,
) -> Iterator[WatchFinding]:
    _, package_name, version = _component_identity(component)
    name = _string(component.get("name")) or package_name
    purl = _string(component.get("purl"))
    for cve_id, osv_ids, summary in _vulnerabilities(match_component_osv(component, osv_records)):
        kev = kev_catalog.get(cve_id)
        if kev_only and kev is None:
            continue
        cve_metadata = kev if kev is not None else {}
        status = vex_index.get((cve_id, purl)) if purl else None
        if status is None:
            status = vex_index.get((cve_id, name))
        yield WatchFinding(
            release_tag=release.tag,
            commit_sha=release.commit_sha,
            component_name=name,
            component_version=version,
            purl=purl,
            cve_id=cve_id,
            osv_ids=osv_ids,
            in_kev=kev is not None,
            kev_date_added=cve_metadata.get("dateAdded"),
            kev_due_date=cve_metadata.get("dueDate"),
            summary=summary or cve_metadata.get("shortDescription", ""),
            vex_status=status,
            suppressed_by_vex=status in {"not_affected", "fixed"},
            early_warning_deadline=_iso_utc(now + timedelta(hours=24)),
            notification_deadline=_iso_utc(now + timedelta(hours=72)),
            final_report_deadline=_iso_utc(now + timedelta(days=14)),
        )


def render_enisa_early_warning(finding: WatchFinding, *, supplier_name: str = "") -> str:
    """Prepare the 24-hour ENISA Single Reporting Platform early warning."""
    kev_status = "Listed in CISA KEV" if finding.in_kev else "Not listed in CISA KEV"
    cve = finding.cve_id if _CVE_ID.fullmatch(finding.cve_id) else "[No CVE assigned]"
    return "\n".join([
        "# ENISA SRP Early Warning (24h) — Draft",
        "",
        "EU Cyber Resilience Act Art. 14(2)(a) — actively exploited vulnerability",
        "",
        f"- Supplier: {supplier_name or '[Supplier name]'}",
        "- Reporting contact: [Name and contact details]",
        f"- Affected release tag: {finding.release_tag}",
        f"- Commit SHA: {finding.commit_sha}",
        f"- Affected component: {finding.component_name} {finding.component_version}",
        f"- PURL: {finding.purl or '[Unavailable]'}",
        f"- CVE: {cve}",
        f"- OSV IDs: {', '.join(finding.osv_ids) or '[Unavailable]'}",
        f"- KEV status: {kev_status}",
        f"- KEV date added: {finding.kev_date_added or '[Unavailable]'}",
        f"- KEV due date: {finding.kev_due_date or '[Unavailable]'}",
        f"- 24h early warning deadline (UTC): {finding.early_warning_deadline}",
        f"- 72h notification deadline (UTC): {finding.notification_deadline}",
        f"- 14d final report planning deadline (UTC): {finding.final_report_deadline}",
        "",
        f"Vulnerability summary: {finding.summary or '[Describe the vulnerability]'}",
        "",
        "[Record when the manufacturer became aware of the vulnerability. Confirm evidence of "
        "active exploitation, whether unlawful or malicious acts are suspected, and the affected "
        "EU Member States where known.]",
        "",
        "[Confirm the applicable final report deadline from the date a corrective or mitigating "
        "measure becomes available.]",
        "",
    ])


def render_user_notification(finding: WatchFinding, *, supplier_name: str = "") -> str:
    """Prepare an affected-user notice for review under EU CRA Art. 14(8)."""
    return "\n".join([
        "# Affected-user security notification — Draft",
        "",
        "EU Cyber Resilience Act Art. 14(8)",
        "",
        f"- Supplier: {supplier_name or '[Supplier name]'}",
        f"- Affected release: {finding.release_tag}",
        f"- Affected component: {finding.component_name} {finding.component_version}",
        f"- Vulnerability: {finding.cve_id}",
        "",
        f"{finding.summary or '[Describe the vulnerability and its impact on users.]'}",
        "",
        "## What users should do",
        "",
        "[List confirmed mitigation and corrective measures. Include the fixed release and "
        "instructions for obtaining and applying the update when available.]",
        "",
        "[Provide a support contact and where users can find further updates.]",
        "",
    ])


def _components(values: object) -> Iterator[_Object]:
    for value in _items(values):
        component = _object(value)
        if component:
            yield component
            yield from _components(component.get("components"))


def _write_drafts(
    drafts_dir: Path,
    findings: Sequence[tuple[WatchFinding, str]],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    drafts: list[tuple[Path, Path, WatchFinding, str]] = []
    for finding, supplier in findings:
        key = json.dumps([
            finding.release_tag, finding.cve_id, finding.component_name,
            finding.component_version, finding.purl,
        ])
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        enisa_path = drafts_dir / f"enisa-early-warning-{digest}.md"
        notice_path = drafts_dir / f"user-notice-{digest}.md"
        _reject_symlinks(enisa_path)
        _reject_symlinks(notice_path)
        drafts.append((enisa_path, notice_path, finding, supplier))
    drafts_dir.mkdir(parents=True, exist_ok=True)
    for enisa_path, notice_path, finding, supplier in drafts:
        warning = render_enisa_early_warning(finding, supplier_name=supplier)
        notice = render_user_notification(finding, supplier_name=supplier)
        _write_atomic(enisa_path, warning.encode("utf-8"))
        _write_atomic(notice_path, notice.encode("utf-8"))
    return tuple(str(draft[0]) for draft in drafts), tuple(str(draft[1]) for draft in drafts)


def watch_archive(
    archive_dir: Path,
    *,
    kev_catalog: _KevCatalog,
    osv_records: Sequence[_Object],
    vex_index: _VexIndex | None = None,
    drafts_dir: Path | None = None,
    now: datetime | None = None,
    supported_only: bool = True,
    kev_only: bool = False,
) -> WatchReport:
    """Scan local archived releases and optionally write drafts for active findings."""
    checked_at = _as_utc(now)
    active: list[tuple[WatchFinding, str]] = []
    suppressed: list[WatchFinding] = []
    scanned = 0
    with _archive_lock(archive_dir):
        for release in _load_manifest(archive_dir):
            if supported_only and not release.supported:
                continue
            path = archive_dir / release.sbom_path
            try:
                raw: object = json.loads(_read_file(path))
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise ArchiveError(f"Invalid SBOM JSON in {path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise ArchiveError(f"Expected a JSON object in {path}")
            sbom = _object(raw)
            scanned += 1
            metadata = _object(sbom.get("metadata"))
            supplier = _string(_object(metadata.get("manufacturer")).get("name"))
            seen: set[WatchFinding] = set()
            components = [metadata.get("component"), *_items(sbom.get("components"))]
            for component in _components(components):
                for finding in _findings(
                    release, component, kev_catalog=kev_catalog, osv_records=osv_records,
                    vex_index=vex_index or {}, kev_only=kev_only, now=checked_at,
                ):
                    if finding in seen:
                        continue
                    seen.add(finding)
                    if finding.suppressed_by_vex:
                        suppressed.append(finding)
                    else:
                        active.append((finding, supplier))
    enisa_drafts: tuple[str, ...] = ()
    user_notice_drafts: tuple[str, ...] = ()
    if drafts_dir is not None and active:
        enisa_drafts, user_notice_drafts = _write_drafts(drafts_dir, active)
    return WatchReport(
        checked_at=_iso_utc(checked_at),
        releases_scanned=scanned,
        active_findings=tuple(finding for finding, _ in active),
        suppressed_findings=tuple(suppressed),
        enisa_drafts=enisa_drafts,
        user_notice_drafts=user_notice_drafts,
    )
