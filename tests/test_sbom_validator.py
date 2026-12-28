"""Exercise offline SBOM generation, import, and BSI validation."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from cra_box.models import SupplierInfo
from cra_box.sbom import SbomError, build_cyclonedx_sbom, parse_supplier
from cra_box.validator import validate_bsi_sbom, validate_bsi_sbom_file

SUPPLIER = SupplierInfo("Acme GmbH", email="sec@acme.eu")
TIMESTAMP = "2026-12-28T10:00:00+05:00"


@pytest.fixture
def sbom(tmp_path: Path) -> dict[str, object]:
    (tmp_path / "requirements.txt").write_text(
        "Requests==2.32.3\npackaging>=24.2\n", encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "example"\nlicense = "MIT"\n'
        'dependencies = ["requests==2.32.3", "typing-extensions>=4.12"]\n',
        encoding="utf-8",
    )
    return build_cyclonedx_sbom(tmp_path, tag="v1.0.0", supplier=SUPPLIER, timestamp=TIMESTAMP)


def test_python_sbom_validates(sbom: dict[str, object], tmp_path: Path) -> None:
    result = validate_bsi_sbom(sbom)
    assert result.valid
    assert result.spec_version == "1.6"
    assert result.component_count == 3
    assert result.issues == ()
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["version"] == 1
    assert str(sbom["serialNumber"]).startswith("urn:uuid:")
    metadata = sbom["metadata"]
    assert isinstance(metadata, dict)
    assert metadata["timestamp"] == "2026-12-28T05:00:00Z"
    root = metadata["component"]
    assert root["purl"] == "pkg:generic/example@v1.0.0"
    assert root["licenses"] == [{"license": {"id": "MIT"}}]

    components = sbom["components"]
    assert isinstance(components, list)
    assert [component["purl"] for component in components] == [
        "pkg:pypi/packaging@24.2",
        "pkg:pypi/requests@2.32.3",
        "pkg:pypi/typing-extensions@4.12",
    ]
    assert components[0]["licenses"] == [{"license": {"id": "NOASSERTION"}}]
    refs = [component["bom-ref"] for component in components]
    dependencies = sbom["dependencies"]
    assert isinstance(dependencies, list)
    assert dependencies[0] == {"ref": root["bom-ref"], "dependsOn": refs}
    assert sbom["compositions"] == [
        {"aggregate": "complete", "assemblies": [root["bom-ref"], *refs]}
    ]
    assert "vulnerabilities" not in sbom

    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    assert validate_bsi_sbom_file(path) == result


@pytest.mark.parametrize(
    "lock",
    [
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "example", "version": "1.0.0"},
                "node_modules/@scope/lib": {"version": "1.2.3", "license": "MIT"},
                "node_modules/@scope/lib/node_modules/leaf": {"version": "3.2.1"},
            },
        },
        {
            "lockfileVersion": 2,
            "dependencies": {
                "@scope/lib": {
                    "version": "1.2.3",
                    "license": "MIT",
                    "dependencies": {"leaf": {"version": "3.2.1"}},
                },
            },
        },
    ],
)
def test_npm_sbom_validates(tmp_path: Path, lock: dict[str, object]) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    artifact = tmp_path / "example.tgz"
    artifact.write_bytes(b"release artifact")
    supplier = SupplierInfo("Acme GmbH", url="https://acme.eu")
    sbom = build_cyclonedx_sbom(tmp_path, tag="v1", supplier=supplier, artifact_path=artifact)
    result = validate_bsi_sbom(sbom)
    assert result.valid
    assert result.component_count == 2
    assert result.issues == ()
    components = sbom["components"]
    assert isinstance(components, list)
    assert [component["purl"] for component in components] == [
        "pkg:npm/%40scope/lib@1.2.3",
        "pkg:npm/leaf@3.2.1",
    ]
    assert components[0]["licenses"] == [{"license": {"id": "MIT"}}]
    repeat = build_cyclonedx_sbom(tmp_path, tag="v1", supplier=supplier, artifact_path=artifact)
    assert repeat["components"] == components
    metadata = sbom["metadata"]
    assert isinstance(metadata, dict)
    root = metadata["component"]
    digest = hashlib.sha512(b"release artifact").hexdigest()
    assert root["hashes"] == [{"alg": "SHA-512", "content": digest}]
    assert {"name": "bsi:component:filename", "value": "example.tgz"} in root["properties"]
    assert {"name": "bsi:component:archive", "value": "true"} in root["properties"]


def test_input_sbom_strips_vulnerabilities(tmp_path: Path) -> None:
    source = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "vulnerabilities": [{"id": "CVE-2025-0001"}],
        "components": [
            {
                "name": "parent",
                "version": "1.0",
                "vulnerabilities": [],
                "components": [{"name": "child", "version": "1.1", "vulnerabilities": []}],
            }
        ],
    }
    path = tmp_path / "input.json"
    path.write_text(json.dumps(source), encoding="utf-8")
    sbom = build_cyclonedx_sbom(tmp_path, tag="v1", supplier=SUPPLIER, input_sbom=path)
    assert '"vulnerabilities"' not in json.dumps(sbom)
    result = validate_bsi_sbom(sbom)
    assert result.valid
    assert result.component_count == 2
    assert result.issues == ()


@pytest.mark.parametrize(
    ("tool", "command"),
    [
        ("syft", ["syft", "scan", "dir:.", "-o", "cyclonedx-json"]),
        ("trivy", ["trivy", "fs", "--format", "cyclonedx", "."]),
    ],
)
def test_external_tool_import(tmp_path: Path, tool: str, command: list[str]) -> None:
    raw = '{"components":[{"name":"dependency","version":"1"}],"vulnerabilities":[]}'
    completed = subprocess.CompletedProcess(command, 0, stdout=raw)
    with patch("cra_box.sbom.subprocess.run", return_value=completed) as run:
        sbom = build_cyclonedx_sbom(tmp_path, tag="v1", supplier=SUPPLIER, external_tool=tool)
    run.assert_called_once_with(
        command, cwd=tmp_path, capture_output=True, text=True, timeout=120, check=True
    )
    assert '"vulnerabilities"' not in json.dumps(sbom)
    assert validate_bsi_sbom(sbom).valid


@pytest.mark.parametrize(
    ("defect", "code"),
    [
        ("old spec", "BSI-SPEC-VERSION"),
        ("no manufacturer", "BSI-MANUFACTURER"),
        ("no contact", "BSI-MANUFACTURER-CONTACT"),
        ("invalid timestamp", "BSI-TIMESTAMP"),
        ("no product hash", "BSI-COMPONENT-SHA512"),
        ("invalid dependency hash", "BSI-COMPONENT-SHA512"),
        ("no executable property", "BSI-COMPONENT-PROPERTY"),
        ("no compositions", "BSI-COMPOSITIONS"),
        ("invalid aggregate", "CDX-SCHEMA"),
    ],
)
def test_missing_or_invalid_fields(sbom: dict[str, object], defect: str, code: str) -> None:
    metadata = sbom["metadata"]
    components = sbom["components"]
    compositions = sbom["compositions"]
    assert isinstance(metadata, dict)
    assert isinstance(components, list)
    assert isinstance(compositions, list)
    if defect == "old spec":
        sbom["specVersion"] = "1.4"
    elif defect == "no manufacturer":
        del metadata["manufacturer"]
    elif defect == "no contact":
        del metadata["manufacturer"]["contact"]
    elif defect == "invalid timestamp":
        metadata["timestamp"] = "2026-02-31T02:00:00Z"
    elif defect == "no product hash":
        del metadata["component"]["hashes"]
    elif defect == "invalid dependency hash":
        components[0]["hashes"][0]["content"] = "A" * 64
    elif defect == "no executable property":
        components[0]["properties"] = [
            prop for prop in components[0]["properties"]
            if prop["name"] != "bsi:component:executable"
        ]
    elif defect == "no compositions":
        del sbom["compositions"]
    elif defect == "invalid aggregate":
        compositions[0]["aggregate"] = "invalid"
    validation = validate_bsi_sbom(sbom)
    assert not validation.valid
    assert any(issue.code == code and issue.severity == "ERROR" for issue in validation.issues)


def test_spec_versions_are_compared_numerically(sbom: dict[str, object]) -> None:
    sbom["specVersion"] = "1.10"
    assert validate_bsi_sbom(sbom).valid


@pytest.mark.parametrize("value", [[{"id": "CVE-2025-0001"}], [], None])
def test_vulnerabilities_key_is_forbidden(sbom: dict[str, object], value: object) -> None:
    sbom["vulnerabilities"] = value
    validation = validate_bsi_sbom(sbom)
    assert not validation.valid
    assert [(issue.code, issue.severity, issue.path) for issue in validation.issues] == [
        ("BSI-VULN-FORBIDDEN", "ERROR", "$.vulnerabilities")
    ]


def test_nested_vulnerabilities_key_is_forbidden(sbom: dict[str, object]) -> None:
    components = sbom["components"]
    assert isinstance(components, list)
    components[0]["vulnerabilities"] = []
    validation = validate_bsi_sbom(sbom)
    assert not validation.valid
    assert any(issue.code == "BSI-VULN-FORBIDDEN" for issue in validation.issues)


def test_parse_supplier() -> None:
    assert parse_supplier(" Acme GmbH <sec@acme.eu> ") == SUPPLIER
    assert parse_supplier("Acme GmbH") == SupplierInfo("Acme GmbH")
    for raw in (" ", "<sec@acme.eu>"):
        with pytest.raises(SbomError):
            parse_supplier(raw)
