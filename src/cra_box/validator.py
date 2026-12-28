"""Validate CycloneDX SBOM structure and the BSI TR-03183-2 v2.1.0 profile."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import cast

from jsonschema import Draft202012Validator, FormatChecker

from .models import BsiValidationIssue, BsiValidationResult

_Object = dict[str, object]
_NONEMPTY_STRING = {"type": "string", "pattern": r"\S"}
_REFS = {"type": "array", "items": _NONEMPTY_STRING, "uniqueItems": True}
_ORGANIZATION = {"$ref": "#/$defs/organization"}
_COMPONENT = {"$ref": "#/$defs/component"}
_AGGREGATES = [
    "complete",
    "incomplete",
    "incomplete_first_party_only",
    "incomplete_first_party_proprietary_only",
    "incomplete_first_party_opensource_only",
    "incomplete_third_party_only",
    "incomplete_third_party_proprietary_only",
    "incomplete_third_party_opensource_only",
    "unknown",
    "not_specified",
]
_COMPONENT_TYPES = [
    "application", "framework", "library", "container", "platform", "operating-system",
    "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
    "cryptographic-asset",
]
_SCHEMA: _Object = {
    "type": "object",
    "required": ["bomFormat", "specVersion", "metadata"],
    "properties": {
        "bomFormat": {"type": "string"},
        "specVersion": {"type": "string"},
        "serialNumber": {
            "type": "string",
            "pattern": r"^urn:uuid:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$",
        },
        "version": {"type": "integer", "minimum": 1},
        "metadata": {
            "type": "object",
            "properties": {
                "timestamp": {"type": "string"},
                "manufacturer": _ORGANIZATION,
                "component": _COMPONENT,
                "tools": {
                    "type": ["array", "object"],
                    "properties": {"components": {"type": "array", "items": _COMPONENT}},
                },
            },
        },
        "components": {"type": "array", "items": _COMPONENT},
        "dependencies": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["ref"],
                "properties": {
                    "ref": _NONEMPTY_STRING,
                    "dependsOn": _REFS,
                    "provides": _REFS,
                },
            },
        },
        "compositions": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["aggregate"],
                "properties": {
                    "aggregate": {"enum": _AGGREGATES},
                    "assemblies": _REFS,
                    "dependencies": _REFS,
                },
            },
        },
    },
    "$defs": {
        "organization": {
            "type": "object",
            "properties": {
                "name": _NONEMPTY_STRING,
                "url": {
                    "type": "array", "items": {"type": "string", "format": "iri-reference"},
                },
                "contact": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string", "format": "email"},
                            "name": _NONEMPTY_STRING,
                            "phone": _NONEMPTY_STRING,
                        },
                    },
                },
            },
        },
        "component": {
            "type": "object",
            "required": ["type", "name"],
            "properties": {
                "type": {"enum": _COMPONENT_TYPES},
                "bom-ref": _NONEMPTY_STRING,
                "name": _NONEMPTY_STRING,
                "version": _NONEMPTY_STRING,
                "purl": {"type": "string"},
                "supplier": _ORGANIZATION,
                "components": {"type": "array", "items": _COMPONENT},
                "licenses": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/licenseChoice"},
                },
                "hashes": {"type": "array", "items": {"$ref": "#/$defs/hash"}},
                "properties": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name", "value"],
                        "properties": {"name": _NONEMPTY_STRING, "value": {"type": "string"}},
                    },
                },
            },
        },
        "licenseChoice": {
            "type": "object",
            "oneOf": [{"required": ["expression"]}, {"required": ["license"]}],
            "properties": {
                "expression": _NONEMPTY_STRING,
                "license": {
                    "type": "object",
                    "oneOf": [{"required": ["id"]}, {"required": ["name"]}],
                    "properties": {"id": _NONEMPTY_STRING, "name": _NONEMPTY_STRING},
                },
            },
        },
        "hash": {
            "type": "object",
            "required": ["alg", "content"],
            "properties": {
                "alg": {
                    "enum": [
                        "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384",
                        "SHA3-512", "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3",
                    ],
                },
                "content": {
                    "type": "string",
                    "pattern": r"^(?=.{32}$|.{40}$|.{64}$|.{96}$|.{128}$)[0-9a-fA-F]+$",
                },
            },
        },
    },
}
_STRUCTURE = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())
_SHA512 = re.compile(r"[0-9a-fA-F]{128}")
_SPEC_VERSION = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_PURL_SEGMENT = r"(?:[a-zA-Z0-9._~+:-]|%[0-9a-fA-F]{2})+"
_PURL = re.compile(
    rf"pkg:[a-z][a-z0-9.+-]*/(?:{_PURL_SEGMENT}/)*{_PURL_SEGMENT}"
    rf"(?:@{_PURL_SEGMENT})?(?:\?[^\s#]+)?(?:#[^\s]+)?"
)


def _object(value: object) -> _Object:
    return cast(_Object, value) if isinstance(value, dict) else {}


def _items(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _string(value: object) -> str:
    return value if isinstance(value, str) else ""


def _issue(code: str, path: str, message: str) -> BsiValidationIssue:
    return BsiValidationIssue(code=code, severity="ERROR", path=path, message=message)


def _json_path(elements: Iterable[str | int]) -> str:
    return "$" + "".join(
        f".{part}" if isinstance(part, str) and part.isidentifier() else f"[{json.dumps(part)}]"
        for part in elements
    )


def _supports_spec_version(version: str) -> bool:
    match = _SPEC_VERSION.fullmatch(version)
    if match is None:
        return False
    major, minor, patch, prerelease = match.groups()
    if prerelease and any(
        part.isdigit() and len(part) > 1 and part.startswith("0") for part in prerelease.split(".")
    ):
        return False
    if major != "1":
        return major != "0"
    if len(minor) > 1 or minor > "6":
        return True
    return minor == "6" and (prerelease is None or patch not in {None, "0"})


def _valid_timestamp(value: object) -> bool:
    timestamp = _string(value)
    if _TIMESTAMP.fullmatch(timestamp) is None:
        return False
    try:
        datetime.fromisoformat(timestamp.upper())
    except ValueError:
        return False
    return True


def _forbidden_fields(value: object, path: str = "$") -> Iterator[BsiValidationIssue]:
    if isinstance(value, dict):
        for key, child in _object(value).items():
            if key == "vulnerabilities":
                yield _issue(
                    "BSI-VULN-FORBIDDEN", f"{path}.vulnerabilities",
                    "The vulnerabilities field is forbidden in a BSI SBOM",
                )
            else:
                segment = f".{key}" if key.isidentifier() else f"[{json.dumps(key)}]"
                yield from _forbidden_fields(child, f"{path}{segment}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _forbidden_fields(child, f"{path}[{index}]")


def _component_issues(component: _Object, path: str) -> Iterator[BsiValidationIssue]:
    for field in ("name", "version"):
        if not _string(component.get(field)).strip():
            yield _issue("BSI-COMPONENT-FIELD", f"{path}.{field}", f"Component {field} is required")
    if not _PURL.fullmatch(_string(component.get("purl"))):
        yield _issue("BSI-COMPONENT-PURL", f"{path}.purl", "A valid package URL is required")
    if not _items(component.get("licenses")):
        yield _issue("BSI-COMPONENT-LICENSE", f"{path}.licenses", "Component licenses are required")

    hashes = map(_object, _items(component.get("hashes")))
    sha512 = [item.get("content") for item in hashes if item.get("alg") == "SHA-512"]
    if not sha512 or not all(_SHA512.fullmatch(_string(content)) for content in sha512):
        yield _issue(
            "BSI-COMPONENT-SHA512", f"{path}.hashes", "A 128-digit hexadecimal SHA-512 is required",
        )

    properties: dict[str, list[str]] = {}
    for item in map(_object, _items(component.get("properties"))):
        properties.setdefault(_string(item.get("name")), []).append(_string(item.get("value")))
    for field in ("filename", "executable", "archive", "structured"):
        name = f"bsi:component:{field}"
        values = properties.get(name, [])
        if field == "filename":
            valid = bool(values) and all(value.strip() for value in values)
        else:
            valid = bool(values) and all(value in {"true", "false"} for value in values)
        if not valid:
            yield _issue(
                "BSI-COMPONENT-PROPERTY", f"{path}.properties", f"Missing or invalid {name}",
            )
    for index, child in enumerate(_items(component.get("components"))):
        yield from _component_issues(_object(child), f"{path}.components[{index}]")


def validate_bsi_sbom(sbom: dict[str, object]) -> BsiValidationResult:
    """Validate the structure and required BSI fields, collecting all failures."""
    issues = [
        _issue("CDX-SCHEMA", _json_path(error.absolute_path), error.message)
        for error in _STRUCTURE.iter_errors(sbom)
    ]
    issues.extend(_forbidden_fields(sbom))
    spec_version = _string(sbom.get("specVersion"))
    if sbom.get("bomFormat") != "CycloneDX":
        issues.append(_issue("BSI-BOM-FORMAT", "$.bomFormat", "Expected CycloneDX"))
    if not _supports_spec_version(spec_version):
        issues.append(
            _issue("BSI-SPEC-VERSION", "$.specVersion", "CycloneDX 1.6 or newer is required")
        )

    metadata = _object(sbom.get("metadata"))
    if not _valid_timestamp(metadata.get("timestamp")):
        issues.append(
            _issue("BSI-TIMESTAMP", "$.metadata.timestamp", "An ISO-8601 timestamp is required")
        )
    manufacturer = _object(metadata.get("manufacturer"))
    if not _string(manufacturer.get("name")).strip():
        issues.append(
            _issue("BSI-MANUFACTURER", "$.metadata.manufacturer", "Manufacturer name is required")
        )
    elif not (
        any(
            _string(_object(contact).get("email")).strip()
            for contact in _items(manufacturer.get("contact"))
        )
        or any(_string(url).strip() for url in _items(manufacturer.get("url")))
    ):
        issues.append(
            _issue(
                "BSI-MANUFACTURER-CONTACT", "$.metadata.manufacturer",
                "A manufacturer email address or URL is required",
            )
        )
    root = _object(metadata.get("component"))
    if root:
        issues.extend(_component_issues(root, "$.metadata.component"))
    else:
        issues.append(_issue("BSI-ROOT-COMPONENT", "$.metadata.component", "Product is required"))

    components = _items(sbom.get("components"))
    for index, component in enumerate(components):
        issues.extend(_component_issues(_object(component), f"$.components[{index}]"))
    if not _items(sbom.get("compositions")):
        issues.append(_issue("BSI-COMPOSITIONS", "$.compositions", "A composition is required"))
    return BsiValidationResult(not issues, spec_version, len(components), tuple(issues))


def validate_bsi_sbom_file(path: Path) -> BsiValidationResult:
    """Read and validate a JSON SBOM, returning file errors as validation issues."""
    try:
        parsed: object = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return BsiValidationResult(False, "", 0, (_issue("BSI-JSON", "$", str(exc)),))
    if not isinstance(parsed, dict):
        issue = _issue("BSI-JSON", "$", "Expected a JSON object")
        return BsiValidationResult(False, "", 0, (issue,))
    return validate_bsi_sbom(_object(parsed))
