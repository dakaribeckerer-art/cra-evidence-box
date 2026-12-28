"""CLI entry point for CRA-Evidence-in-a-Box."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn, cast

import httpx
import typer

from . import __version__
from .archive import (
    ArchiveError,
    _archive_lock,
    _load_manifest,
    _read_file,
    archive_release,
    verify_archive_integrity,
)
from .license import LicenseError, verify_offline_license
from .models import (
    EXIT_CONFIG_ERROR,
    EXIT_FINDINGS,
    BsiValidationResult,
    VexJustification,
    VexStatus,
)
from .sbom import build_cyclonedx_sbom, parse_supplier
from .templates import generate_cra_docs
from .validator import validate_bsi_sbom, validate_bsi_sbom_file
from .vex import VALID_JUSTIFICATIONS, VALID_STATUSES, add_vex_statement, load_vex_index
from .watchdog import (
    _component_identity,
    _components,
    fetch_kev_catalog,
    load_kev_catalog,
    load_osv_bundle,
    query_osv_batch,
    watch_archive,
)

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class _Format(StrEnum):
    TEXT = "text"
    JSON = "json"


class _ExternalTool(StrEnum):
    SYFT = "syft"
    TRIVY = "trivy"


class _ProductClass(StrEnum):
    DEFAULT = "default"
    CLASS_I = "class-i"
    CLASS_II = "class-ii"


_FormatOption = Annotated[_Format, typer.Option("--format", help="Output format.")]

app = typer.Typer(
    name="cra-box",
    help=(
        "Local-first EU CRA CycloneDX 1.6 SBOM, 10-year archive, "
        "OpenVEX, and ENISA Art. 14 Watchdog."
    ),
    add_completion=False,
)


@app.callback()
def _root(
    license_key: Annotated[
        str | None,
        typer.Option("--license-key", envvar="CRA_BOX_LICENSE_KEY", help="Offline Pro license."),
    ] = None,
) -> None:
    """CRA-Evidence-in-a-Box CLI."""
    public_key = os.environ.get("CRA_BOX_LICENSE_PUBLIC_KEY")
    if public_key is not None:
        try:
            if not license_key:
                raise LicenseError("A Pro license key is required")
            claims = verify_offline_license(license_key, public_key)
            if claims.tier != "pro":
                raise LicenseError("The license must have the pro tier")
        except LicenseError as exc:
            _configuration_error(exc)


def _configuration_error(exc: Exception, output_format: _Format = _Format.TEXT) -> NoReturn:
    if output_format == _Format.JSON:
        typer.echo(json.dumps({"error": str(exc)}))
    else:
        typer.echo(str(exc), err=True)
    raise typer.Exit(EXIT_CONFIG_ERROR)


@app.command()
def version() -> None:
    """Print cra-box version."""
    typer.echo(f"cra-box {__version__}")


def _head_commit(project_dir: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(project_dir), "rev-parse", "--verify", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _print_validation(result: BsiValidationResult, output_format: _Format) -> None:
    if output_format == _Format.JSON:
        typer.echo(json.dumps(asdict(result)))
        return
    if result.valid:
        typer.echo(
            f"Valid BSI TR-03183-2 SBOM (CycloneDX {result.spec_version}, "
            f"{result.component_count} components)"
        )
    else:
        for issue in result.issues:
            typer.echo(f"{issue.severity} {issue.code} at {issue.path} — {issue.message}")


@app.command()
def build(
    tag: Annotated[str, typer.Option("--tag", help="Release tag (e.g. v1.0.0).")],
    supplier: Annotated[
        str,
        typer.Option("--supplier", help="Manufacturer name or 'Name <email|https://url>'."),
    ],
    supplier_email: Annotated[
        str | None, typer.Option("--supplier-email", help="Manufacturer contact email.")
    ] = None,
    supplier_url: Annotated[
        str | None, typer.Option("--supplier-url", help="Manufacturer website or repo URL.")
    ] = None,
    project_dir: Annotated[Path, typer.Option("--dir")] = Path("."),
    archive_dir: Annotated[Path, typer.Option("--archive-dir")] = Path("sbom-archive"),
    product_name: Annotated[str | None, typer.Option("--product-name")] = None,
    commit_sha: Annotated[str | None, typer.Option("--commit-sha")] = None,
    input_sbom: Annotated[Path | None, typer.Option("--input-sbom")] = None,
    artifact: Annotated[Path | None, typer.Option("--artifact")] = None,
    external_tool: Annotated[_ExternalTool | None, typer.Option("--external-tool")] = None,
    output_format: _FormatOption = _Format.TEXT,
) -> None:
    """Build, validate, and archive a CycloneDX 1.6 SBOM."""
    try:
        if not project_dir.is_dir():
            raise ValueError(f"Expected a project directory at {project_dir}")
        if commit_sha is None:
            commit_sha = _head_commit(project_dir)
        sbom = build_cyclonedx_sbom(
            project_dir,
            tag=tag,
            supplier=parse_supplier(
                supplier, email=supplier_email, url=supplier_url, project_dir=project_dir
            ),
            commit_sha=commit_sha or None,
            product_name=product_name,
            artifact_path=artifact,
            input_sbom=input_sbom,
            external_tool=external_tool,
        )
        result = validate_bsi_sbom(sbom)
        if not result.valid:
            _print_validation(result, output_format)
            raise typer.Exit(EXIT_FINDINGS)
        entry = archive_release(archive_dir, tag=tag, commit_sha=commit_sha, sbom=sbom)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        _configuration_error(exc, output_format)

    sbom_path = archive_dir / entry.sbom_path
    if output_format == _Format.JSON:
        typer.echo(
            json.dumps({
                "sbom_path": str(sbom_path),
                "release": asdict(entry),
                "validation": asdict(result),
            })
        )
    else:
        _print_validation(result, output_format)
        typer.echo(f"Archived {tag} at {sbom_path}")


@app.command()
def validate(sbom_path: Path, output_format: _FormatOption = _Format.TEXT) -> None:
    """Validate an SBOM against BSI TR-03183-2."""
    result = validate_bsi_sbom_file(sbom_path)
    _print_validation(result, output_format)
    if any(issue.code == "BSI-JSON" for issue in result.issues):
        raise typer.Exit(EXIT_CONFIG_ERROR)
    if not result.valid:
        raise typer.Exit(EXIT_FINDINGS)


def _require_archive(archive_dir: Path) -> None:
    if not (archive_dir / "manifest.json").is_file():
        raise ArchiveError(f"Missing archive manifest in {archive_dir}")


@app.command("archive-verify")
def archive_verify(archive_dir: Path, output_format: _FormatOption = _Format.TEXT) -> None:
    """Verify both hashes in the ten-year SBOM archive manifest."""
    try:
        _require_archive(archive_dir)
    except (ArchiveError, OSError) as exc:
        _configuration_error(exc, output_format)
    errors = verify_archive_integrity(archive_dir)
    if output_format == _Format.JSON:
        typer.echo(json.dumps({"valid": not errors, "errors": errors}))
    elif errors:
        for error in errors:
            typer.echo(error)
    else:
        typer.echo("Archive integrity verified (SHA-256 and SHA-512)")
    if errors:
        raise typer.Exit(EXIT_FINDINGS)


def _live_osv_records(archive_dir: Path) -> list[dict[str, object]]:
    components: dict[tuple[str, str, str], dict[str, object]] = {}
    for release in _load_manifest(archive_dir):
        if not release.supported:
            continue
        path = archive_dir / release.sbom_path
        sbom: object = json.loads(_read_file(path))
        if not isinstance(sbom, dict):
            raise ArchiveError(f"Expected a JSON object in {path}")
        metadata: object = sbom.get("metadata")
        root: object = metadata.get("component") if isinstance(metadata, dict) else None
        for component in (*_components([root]), *_components(sbom.get("components"))):
            identity = _component_identity(component)
            if all(identity):
                components.setdefault(identity, component)
    return query_osv_batch(list(components.values()))


@app.command()
def watch(
    archive_dir: Annotated[Path, typer.Option("--archive")],
    kev_file: Annotated[Path | None, typer.Option("--kev-file")] = None,
    osv_file: Annotated[Path | None, typer.Option("--osv-file")] = None,
    vex_dir: Annotated[Path | None, typer.Option("--vex-dir")] = None,
    drafts_dir: Annotated[Path | None, typer.Option("--drafts-dir")] = None,
    kev_only: Annotated[bool, typer.Option("--kev-only")] = False,
    output_format: _FormatOption = _Format.TEXT,
    fail_on_findings: Annotated[
        bool, typer.Option("--fail-on-findings/--no-fail-on-findings")
    ] = True,
) -> None:
    """Scan supported releases using local feeds or the live KEV and OSV services."""
    try:
        _require_archive(archive_dir)
        vex_index = load_vex_index([vex_dir]) if vex_dir is not None else None
        kev = load_kev_catalog(kev_file) if kev_file is not None else fetch_kev_catalog(_KEV_URL)
        # Match OSV results against the same archive that supplied the queried versions.
        with _archive_lock(archive_dir):
            osv = (
                load_osv_bundle(osv_file)
                if osv_file is not None
                else _live_osv_records(archive_dir)
            )
            report = watch_archive(
                archive_dir,
                kev_catalog=kev,
                osv_records=osv,
                vex_index=vex_index,
                drafts_dir=drafts_dir,
                kev_only=kev_only,
            )
    except (OSError, ValueError, httpx.HTTPError) as exc:
        _configuration_error(exc, output_format)

    if output_format == _Format.JSON:
        typer.echo(json.dumps(asdict(report)))
    else:
        typer.echo(
            f"Scanned {report.releases_scanned} releases. "
            f"{len(report.active_findings)} active, {len(report.suppressed_findings)} suppressed."
        )
        for finding in report.active_findings:
            kev_label = " (CISA KEV)" if finding.in_kev else ""
            typer.echo(
                f"{finding.release_tag} — {finding.cve_id} — "
                f"{finding.component_name} {finding.component_version}{kev_label}"
            )
        for path in (*report.enisa_drafts, *report.user_notice_drafts):
            typer.echo(f"Wrote {path}")
    if fail_on_findings and report.active_findings:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("vex-add")
def vex_add(
    vex_path: Path,
    vuln: Annotated[str, typer.Option("--vuln")],
    product: Annotated[str, typer.Option("--product")],
    status: Annotated[str, typer.Option("--status", metavar="|".join(VALID_STATUSES))],
    justification: Annotated[
        str | None, typer.Option("--justification", metavar="|".join(VALID_JUSTIFICATIONS))
    ] = None,
    impact: Annotated[str, typer.Option("--impact")] = "",
    author: Annotated[str, typer.Option("--author")] = "cra-box",
    audit_log: Annotated[Path | None, typer.Option("--audit-log")] = None,
) -> None:
    """Record an OpenVEX statement and optionally update an audit log."""
    try:
        add_vex_statement(
            vex_path,
            vuln_id=vuln,
            product_purl=product,
            status=cast(VexStatus, status),
            justification=cast("VexJustification | None", justification),
            impact_statement=impact,
            author=author,
            audit_log_path=audit_log,
        )
    except (ValueError, OSError) as exc:
        _configuration_error(exc)
    typer.echo(f"Updated {vex_path}")


@app.command("init-docs")
def init_docs(
    output_dir: Path,
    product: Annotated[str, typer.Option("--product")],
    supplier: Annotated[str, typer.Option("--supplier")],
    product_class: Annotated[
        _ProductClass, typer.Option("--product-class")
    ] = _ProductClass.DEFAULT,
) -> None:
    """Generate editable CRA policies and a reporting drill runbook."""
    try:
        paths = generate_cra_docs(
            output_dir,
            product_name=product,
            supplier=parse_supplier(supplier),
            product_class=product_class.value,
        )
    except (OSError, ValueError) as exc:
        _configuration_error(exc)
    for path in paths:
        typer.echo(f"Wrote {path}")


def main() -> None:
    app()
