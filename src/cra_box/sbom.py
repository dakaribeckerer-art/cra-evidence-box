"""Discover components and build a CycloneDX 1.6 software bill of materials."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tomllib
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from urllib.parse import quote
from uuid import uuid4

from . import __version__
from .models import SupplierInfo

_Object = dict[str, object]
_PYTHON_REQUIREMENT = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)")
_PYTHON_VERSION = re.compile(
    r"(?:^|,)\s*(?:==|>=)\s*([a-zA-Z0-9][a-zA-Z0-9._!+-]*)(?=\s*(?:[,)]|$)|\s+--)"
)
_SHA512 = re.compile(r"[0-9a-fA-F]{128}")
_ARCHIVE_SUFFIXES = {".7z", ".bz2", ".gz", ".jar", ".tar", ".tgz", ".whl", ".xz", ".zip"}
_EXECUTABLE_SUFFIXES = {".bat", ".cmd", ".com", ".exe", ".msi", ".sh"}
_STRUCTURED_SUFFIXES = {".csv", ".json", ".toml", ".xml", ".yaml", ".yml"}
_COMMON_SPDX_IDS = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "ISC",
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "MIT", "MPL-2.0", "Unlicense", "Zlib",
}


class SbomError(ValueError):
    """Raised when an SBOM cannot be read or built from the supplied data."""


def _normalize_contact_url(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:]
    if cleaned.startswith(("http://", "https://")) and not any(ch.isspace() for ch in cleaned):
        if cleaned.endswith(".git") and "github.com/" in cleaned:
            cleaned = cleaned[:-4]
        return cleaned
    return None


def _normalize_contact_email(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if re.fullmatch(r"[^<>\s@]+@[^<>\s@]+\.[^<>\s@]+", cleaned):
        return cleaned
    return None


def _discover_project_contact(project_dir: Path) -> tuple[str | None, str | None]:
    meta = _project_metadata(project_dir)
    email: str | None = None
    url: str | None = None

    urls = _object(meta.get("urls"))
    for key in ("Homepage", "homepage", "Repository", "repository", "Documentation", *urls.keys()):
        cand = _normalize_contact_url(_string(urls.get(key)))
        if cand:
            url = cand
            break

    for people_key in ("authors", "maintainers"):
        people = meta.get(people_key)
        if isinstance(people, list):
            for person in people:
                cand_email = _normalize_contact_email(_string(_object(person).get("email")))
                if cand_email:
                    email = cand_email
                    break
        if email:
            break

    pkg_json = project_dir / "package.json"
    if (email is None or url is None) and pkg_json.is_file():
        pkg = _read_json(_read_text(pkg_json), str(pkg_json))
        if url is None:
            url = _normalize_contact_url(_string(pkg.get("homepage")))
        if url is None:
            repo_field = pkg.get("repository")
            repo_raw = _string(repo_field) or _string(_object(repo_field).get("url"))
            url = _normalize_contact_url(repo_raw)
        if email is None:
            author_field = pkg.get("author")
            if isinstance(author_field, dict):
                email = _normalize_contact_email(_string(_object(author_field).get("email")))
                if url is None:
                    url = _normalize_contact_url(_string(_object(author_field).get("url")))
            elif isinstance(author_field, str) and "<" in author_field and ">" in author_field:
                m_em = re.search(r"<\s*([^<>\s]+@[^<>\s]+)\s*>", author_field)
                if m_em:
                    email = _normalize_contact_email(m_em.group(1))

    return email, url


def parse_supplier(
    raw: str,
    *,
    email: str | None = None,
    url: str | None = None,
    project_dir: Path | None = None,
) -> SupplierInfo:
    """Parse a supplier name with optional inline/explicit email or URL and manifest fallback."""
    parsed_email: str | None = None
    parsed_url: str | None = None
    if "<" in raw or ">" in raw:
        match = re.fullmatch(r"\s*([^<>]*)<\s*([^<>\s]+)\s*>\s*", raw)
        if match is None:
            raise SbomError("Expected a supplier name or 'Name <email|https://url>'")
        name, bracketed = match.groups()
        if bracketed.startswith(("http://", "https://")):
            parsed_url = _normalize_contact_url(bracketed)
            if parsed_url is None:
                raise SbomError(f"Invalid supplier URL: {bracketed}")
        elif "@" in bracketed:
            parsed_email = bracketed
        else:
            raise SbomError("Expected a supplier name or a supplier name with an email or URL")
    else:
        name = raw

    if not name.strip():
        raise SbomError("Supplier name must not be empty")

    if email is not None:
        checked_email = _normalize_contact_email(email)
        if checked_email is None:
            raise SbomError(f"Invalid supplier email: {email}")
        parsed_email = checked_email

    if url is not None:
        checked_url = _normalize_contact_url(url)
        if checked_url is None:
            raise SbomError(f"Invalid supplier URL: {url}")
        parsed_url = checked_url

    if (
        parsed_email is None
        and parsed_url is None
        and project_dir is not None
        and project_dir.is_dir()
    ):
        disc_email, disc_url = _discover_project_contact(project_dir)
        parsed_email = disc_email
        parsed_url = disc_url

    return SupplierInfo(name=name.strip(), email=parsed_email, url=parsed_url)


def compute_file_sha512(path: Path) -> str:
    """Hash a file without loading it into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha512").hexdigest()


def compute_bytes_sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _object(value: object) -> _Object:
    return cast(_Object, value) if isinstance(value, dict) else {}


def _string(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _read_json(data: str, source: str) -> _Object:
    try:
        parsed: object = json.loads(data)
    except ValueError as exc:
        raise SbomError(f"Invalid JSON in {source}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SbomError(f"Expected a JSON object in {source}")
    return _object(parsed)


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise SbomError(f"Cannot read {path}: {exc}") from exc


def _project_metadata(project_dir: Path) -> _Object:
    path = project_dir / "pyproject.toml"
    if not path.is_file():
        return {}
    try:
        return _object(tomllib.loads(_read_text(path)).get("project"))
    except tomllib.TOMLDecodeError as exc:
        raise SbomError(f"Invalid TOML in {path}: {exc}") from exc


def _purl(ecosystem: str, name: str, version: str) -> str:
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "npm":
        name = name.lower()
    safe = "/" if ecosystem == "npm" else ""
    return f"pkg:{ecosystem}/{quote(name, safe=safe)}@{quote(version, safe='')}"


def _licenses(value: object) -> list[_Object]:
    name = _string(value) or _string(_object(value).get("text"))
    if not name:
        return [{"license": {"id": "NOASSERTION"}}]
    key = "id" if name in _COMMON_SPDX_IDS else "name"
    return [{"license": {key: name}}]


def _library(ecosystem: str, name: str, version: str, license_info: object = None) -> _Object:
    return {
        "type": "library",
        "name": name,
        "version": version,
        "purl": _purl(ecosystem, name, version),
        "licenses": _licenses(license_info),
    }


def _python_components(requirements: list[object]) -> Iterator[_Object]:
    for requirement in requirements:
        line = _string(requirement).partition(";")[0]
        match = _PYTHON_REQUIREMENT.fullmatch(re.split(r"\s+#", line, maxsplit=1)[0])
        if match is None:
            continue
        name, specifiers = match.groups()
        version = _PYTHON_VERSION.search(specifiers.strip().removeprefix("("))
        if version:
            yield _library("pypi", name, version[1])


def _npm_dependencies(entries: _Object) -> Iterator[_Object]:
    for name, value in entries.items():
        entry = _object(value)
        if name and (version := _string(entry.get("version"))):
            yield _library("npm", name, version, entry.get("license"))
        yield from _npm_dependencies(_object(entry.get("dependencies")))


def _npm_components(lock: _Object) -> Iterator[_Object]:
    packages = _object(lock.get("packages"))
    if not packages:
        yield from _npm_dependencies(_object(lock.get("dependencies")))
        return
    for path, value in packages.items():
        if not path:
            continue
        entry = _object(value)
        _, separator, package_path = f"/{path}".rpartition("/node_modules/")
        inferred_name = package_path if separator else Path(path).name
        name = _string(entry.get("name")) or inferred_name
        version = _string(entry.get("version"))
        if name and version:
            yield _library("npm", name, version, entry.get("license"))


def _without_vulnerabilities(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: _without_vulnerabilities(child)
            for key, child in _object(value).items()
            if key != "vulnerabilities"
        }
    if isinstance(value, list):
        return [_without_vulnerabilities(child) for child in value]
    return value


def _imported_components(bom: _Object) -> list[_Object]:
    components = bom.get("components", [])
    if not isinstance(components, list) or not all(isinstance(item, dict) for item in components):
        raise SbomError("Expected the CycloneDX components field to be a list of objects")
    return [_object(_without_vulnerabilities(item)) for item in components]


def _scan(project_dir: Path, tool: str) -> _Object:
    commands = {
        "syft": ["syft", "scan", "dir:.", "-o", "cyclonedx-json"],
        "trivy": ["trivy", "fs", "--format", "cyclonedx", "."],
    }
    if tool not in commands:
        raise SbomError(f"Unsupported SBOM tool: {tool}")
    try:
        result = subprocess.run(
            commands[tool], cwd=project_dir, capture_output=True, text=True, timeout=120, check=True
        )
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise SbomError(f"Cannot generate an SBOM with {tool}: {exc}") from exc
    return _read_json(result.stdout, tool)


def discover_components(
    project_dir: Path, *, input_sbom: Path | None = None, external_tool: str | None = None
) -> list[dict[str, object]]:
    """Read imported components or discover dependencies from local manifests."""
    if input_sbom is not None:
        return _imported_components(_read_json(_read_text(input_sbom), str(input_sbom)))
    if external_tool is not None:
        return _imported_components(_scan(project_dir, external_tool))

    requirements: list[object] = []
    requirements_path = project_dir / "requirements.txt"
    if requirements_path.is_file():
        requirements.extend(_read_text(requirements_path).splitlines())
    dependencies = _project_metadata(project_dir).get("dependencies")
    if isinstance(dependencies, list):
        requirements.extend(dependencies)

    components = list(_python_components(requirements))
    lock_path = project_dir / "package-lock.json"
    if lock_path.is_file():
        components.extend(_npm_components(_read_json(_read_text(lock_path), str(lock_path))))
    indexed = {_string(component["purl"]): component for component in components}
    return [indexed[purl] for purl in sorted(indexed)]


def _organization(supplier: SupplierInfo) -> _Object:
    organization: _Object = {"name": supplier.name.strip()}
    if supplier.email:
        organization["contact"] = [{"email": supplier.email.strip()}]
    if supplier.url:
        organization["url"] = [supplier.url.strip()]
    return organization


def _properties(filename: str, *, executable: bool = False) -> list[_Object]:
    suffix = Path(filename).suffix.lower()
    values = {
        "filename": filename,
        "executable": str(executable or suffix in _EXECUTABLE_SUFFIXES).lower(),
        "archive": str(suffix in _ARCHIVE_SUFFIXES).lower(),
        "structured": str(suffix in _STRUCTURED_SUFFIXES).lower(),
    }
    return [{"name": f"bsi:component:{key}", "value": value} for key, value in values.items()]


def _descriptor_hash(descriptor: Mapping[str, object]) -> str:
    return compute_bytes_sha512(
        json.dumps(descriptor, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )


def _enrich_component(component: _Object, supplier: SupplierInfo) -> _Object:
    name, version = _string(component.get("name")), _string(component.get("version"))
    if not name or not version:
        raise SbomError(f"Each imported component needs a name and version (got {name!r})")
    purl = _string(component.get("purl")) or _purl("generic", name, version)
    component_type = _string(component.get("type")) or "library"
    by_name = {item["name"]: item for item in _properties(name.rsplit("/", 1)[-1] or name)}
    extra_properties: list[_Object] = []
    existing_properties = component.get("properties")
    if isinstance(existing_properties, list):
        for value in existing_properties:
            item = _object(value)
            key, prop_value = _string(item.get("name")), item.get("value")
            if not key or not isinstance(prop_value, str):
                continue
            if key not in by_name:
                extra_properties.append(item)
                continue
            valid = (
                bool(prop_value.strip()) if key == "bsi:component:filename"
                else prop_value in {"true", "false"}
            )
            if valid:
                by_name[key] = {"name": key, "value": prop_value}

    existing_hashes = component.get("hashes")
    hashes = []
    if isinstance(existing_hashes, list):
        for item in map(_object, existing_hashes):
            algorithm, content = item.get("alg"), item.get("content")
            if not isinstance(algorithm, str) or not isinstance(content, str):
                continue
            if algorithm != "SHA-512" or _SHA512.fullmatch(content):
                hashes.append(item)
    if not any(item.get("alg") == "SHA-512" for item in hashes):
        descriptor = {"type": component_type, "name": name, "version": version, "purl": purl}
        hashes.append({"alg": "SHA-512", "content": _descriptor_hash(descriptor)})

    organization = _object(component.get("supplier"))
    if not _string(organization.get("name")):
        organization = _organization(supplier)
    licenses = component.get("licenses")
    return {
        **component,
        "type": component_type,
        "name": name,
        "version": version,
        "bom-ref": f"component:{purl}",
        "purl": purl,
        "licenses": licenses if isinstance(licenses, list) and licenses else _licenses(None),
        "hashes": hashes,
        "supplier": organization,
        "properties": [*by_name.values(), *extra_properties],
    }


def _flatten_components(components: list[_Object]) -> Iterator[_Object]:
    for component in components:
        children = component.pop("components", [])
        if not isinstance(children, list) or not all(isinstance(item, dict) for item in children):
            raise SbomError("Expected nested CycloneDX components to be a list of objects")
        yield component
        yield from _flatten_components([_object(child) for child in children])


def _timestamp(value: str | None) -> str:
    if value is None:
        return datetime.now(UTC).isoformat().replace("+00:00", "Z")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise SbomError(f"Invalid SBOM timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise SbomError("SBOM timestamp must include a time zone")
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def build_cyclonedx_sbom(
    project_dir: Path,
    *,
    tag: str,
    supplier: SupplierInfo,
    commit_sha: str | None = None,
    product_name: str | None = None,
    artifact_path: Path | None = None,
    input_sbom: Path | None = None,
    external_tool: str | None = None,
    timestamp: str | None = None,
) -> dict[str, object]:
    """Build a CycloneDX 1.6 SBOM with the fields required by the BSI profile."""
    project = _project_metadata(project_dir)
    if not supplier.name.strip() or not tag.strip():
        raise SbomError("Supplier name and release tag must not be empty")
    name = _string(product_name) or _string(project.get("name")) or project_dir.resolve().name
    if not name:
        raise SbomError("Product name must not be empty")
    purl = _purl("generic", name, tag)
    root_ref = f"application:{purl}"
    descriptor = {"name": name, "version": tag, "purl": purl, "commit_sha": commit_sha}
    if artifact_path is None:
        digest = _descriptor_hash(descriptor)
    else:
        try:
            digest = compute_file_sha512(artifact_path)
        except OSError as exc:
            raise SbomError(f"Cannot hash artifact {artifact_path}: {exc}") from exc
    filename = artifact_path.name if artifact_path is not None else name
    executable = artifact_path is not None and os.access(artifact_path, os.X_OK)

    raw = discover_components(project_dir, input_sbom=input_sbom, external_tool=external_tool)
    components: list[_Object] = []
    ref_counts: dict[str, int] = {}
    for component in _flatten_components(raw):
        enriched = _enrich_component(component, supplier)
        ref = _string(enriched["bom-ref"])
        count = ref_counts.get(ref, 0) + 1
        ref_counts[ref] = count
        if count > 1:
            enriched["bom-ref"] = f"{count}:{ref}"
        components.append(enriched)
    components.sort(key=lambda component: _string(component["bom-ref"]))
    refs = [_string(component["bom-ref"]) for component in components]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(timestamp),
            "tools": {
                "components": [{"type": "application", "name": "cra-box", "version": __version__}]
            },
            "manufacturer": _organization(supplier),
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": name,
                "version": tag,
                "purl": purl,
                "licenses": _licenses(project.get("license")),
                "hashes": [{"alg": "SHA-512", "content": digest}],
                "properties": _properties(filename, executable=executable),
            },
        },
        "components": components,
        "dependencies": [
            {"ref": root_ref, "dependsOn": refs},
            *({"ref": ref, "dependsOn": []} for ref in refs),
        ],
        "compositions": [{"aggregate": "complete", "assemblies": [root_ref, *refs]}],
    }
