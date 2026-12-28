"""Manage OpenVEX statements and verify their audit trail."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import cast, get_args
from uuid import uuid4

from .archive import (
    ArchiveError,
    _archive_lock,
    _as_utc,
    _iso_utc,
    _json_bytes,
    _read_file,
    _reject_symlinks,
    _write_atomic,
)
from .models import VexJustification, VexStatus

VALID_JUSTIFICATIONS: tuple[str, ...] = get_args(VexJustification)
VALID_STATUSES: tuple[str, ...] = get_args(VexStatus)
_CONTEXT = "https://openvex.dev/ns/v0.2.0"
_GENESIS_HASH = "0" * 64
_MIN_TIME = datetime.min.replace(tzinfo=UTC)
_Object = dict[str, object]


class VexError(ValueError):
    """An OpenVEX document or audit log could not be used."""


def _read_document(content: bytes, path: Path) -> _Object:
    try:
        value: object = json.loads(content)
    except (UnicodeError, ValueError) as exc:
        raise VexError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise VexError(f"Expected an OpenVEX object in {path}")
    document = cast(_Object, value)
    if document.get("@context") != _CONTEXT or not isinstance(document.get("statements"), list):
        raise VexError(f"Expected an OpenVEX v0.2.0 document with statements in {path}")
    return document


def _entry_hash(record: _Object) -> str:
    """Hash the record's sorted, compact UTF-8 JSON without its entry_hash."""
    payload = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _audit_chain(content: bytes) -> tuple[str, list[str]]:
    previous = _GENESIS_HASH
    errors: list[str] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        try:
            value: object = json.loads(line.decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("Expected a JSON object")
            record = cast(_Object, value)
            entry_hash = record.pop("entry_hash", None)
            computed_hash = _entry_hash(record)
        except ValueError as exc:
            errors.append(f"Line {line_number}: {exc}")
            continue
        if record.get("prev_hash") != previous:
            errors.append(f"Line {line_number}: prev_hash mismatch")
        if entry_hash != computed_hash:
            errors.append(f"Line {line_number}: entry_hash mismatch")
        if isinstance(entry_hash, str):
            previous = entry_hash
    return previous, errors


def verify_audit_log(audit_log_path: Path) -> list[str]:
    """Return chain or file errors, with an empty list for a valid audit log."""
    try:
        with _archive_lock(audit_log_path.parent):
            _, errors = _audit_chain(_read_file(audit_log_path))
    except (ArchiveError, OSError) as exc:
        return [str(exc)]
    return errors


def add_vex_statement(
    vex_path: Path,
    *,
    vuln_id: str,
    product_purl: str,
    status: VexStatus,
    justification: VexJustification | None = None,
    impact_statement: str = "",
    author: str = "cra-box",
    audit_log_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    """Add a statement and optionally append it to the verified audit chain."""
    vuln_id, product_purl, author = vuln_id.strip(), product_purl.strip(), author.strip()
    impact_statement = impact_statement.strip()
    if not vuln_id or not product_purl or not author:
        raise VexError("Vulnerability ID, product PURL, and author must be non-empty")
    if status not in VALID_STATUSES:
        raise VexError(f"Invalid OpenVEX status: {status!r}")
    if justification is not None and justification not in VALID_JUSTIFICATIONS:
        raise VexError(f"Invalid OpenVEX justification: {justification!r}")
    if status == "not_affected" and justification is None and not impact_statement:
        raise VexError("not_affected requires a justification or impact statement")

    timestamp = _iso_utc(_as_utc(now))
    statement: _Object = {
        "vulnerability": {"name": vuln_id},
        "products": [{"@id": product_purl}],
        "status": status,
        "timestamp": timestamp,
    }
    if justification is not None:
        statement["justification"] = justification
    if impact_statement:
        statement["impact_statement"] = impact_statement
    if status == "affected":
        statement["action_statement"] = "Review the vulnerability and determine mitigation."

    try:
        _reject_symlinks(vex_path)
        vex_path = Path(os.path.abspath(vex_path))
        parents = {vex_path.parent}
        if audit_log_path is not None:
            _reject_symlinks(audit_log_path)
            audit_log_path = Path(os.path.abspath(audit_log_path))
            if audit_log_path == vex_path:
                raise VexError("The audit log and OpenVEX document must be separate files")
            parents.add(audit_log_path.parent)
        with ExitStack() as locks:
            for parent in sorted(parents):
                locks.enter_context(_archive_lock(parent, write=True))
            audit_update = None
            if audit_log_path is not None:
                audit_update = _append_record(
                    audit_log_path,
                    {
                        "timestamp": timestamp,
                        "author": author,
                        "vuln_id": vuln_id,
                        "product_purl": product_purl,
                        "status": status,
                        "justification": justification,
                        "impact_statement": impact_statement,
                    },
                )
            previous = _read_file(vex_path) if vex_path.exists() else None
            document = _update_document(vex_path, previous, statement, timestamp, author)
            _write_atomic(vex_path, _json_bytes(document))
            if audit_log_path is not None and audit_update is not None:
                try:
                    _write_atomic(audit_log_path, audit_update)
                except ArchiveError:
                    if previous is None:
                        vex_path.unlink()
                    else:
                        _write_atomic(vex_path, previous)
                    raise
    except (ArchiveError, OSError, UnicodeError) as exc:
        raise VexError(str(exc)) from exc
    return document


def _update_document(
    path: Path, previous: bytes | None, statement: _Object, timestamp: str, author: str
) -> _Object:
    if previous is None:
        return {
            "@context": _CONTEXT,
            "@id": f"urn:uuid:{uuid4()}",
            "author": author,
            "timestamp": timestamp,
            "version": 1,
            "statements": [statement],
        }
    document = _read_document(previous, path)
    version = document.get("version")
    if type(version) is not int or version < 1:
        raise VexError(f"Expected a positive OpenVEX version in {path}")
    statements = cast(list[object], document["statements"])
    statements.append(statement)
    document.update(author=author, last_updated=timestamp, version=version + 1)
    return document


def _append_record(path: Path, record: _Object) -> bytes:
    content = _read_file(path) if path.exists() else b""
    previous, errors = _audit_chain(content)
    if errors:
        raise VexError(f"Invalid audit log {path}: {'; '.join(errors)}")
    record["prev_hash"] = previous
    record["entry_hash"] = _entry_hash(record)
    return (
        (content + b"\n" if content and not content.endswith(b"\n") else content)
        + json.dumps(record, sort_keys=True, ensure_ascii=False).encode("utf-8")
        + b"\n"
    )


def _timestamp(value: object, path: Path) -> datetime:
    if isinstance(value, str):
        try:
            return _as_utc(datetime.fromisoformat(value))
        except ValueError as exc:
            raise VexError(f"Invalid OpenVEX timestamp {value!r} in {path}") from exc
    return _MIN_TIME


def _object(value: object) -> _Object:
    return cast(_Object, value) if isinstance(value, dict) else {}


def load_vex_index(vex_paths: Sequence[Path]) -> dict[tuple[str, str], str]:
    """Index the latest statement for each vulnerability and product pair."""
    latest: dict[tuple[str, str], tuple[datetime, str]] = {}
    try:
        for source in vex_paths:
            _reject_symlinks(source)
            paths = sorted(source.glob("*.json")) if source.is_dir() else [source]
            for path in paths:
                document = _read_document(_read_file(path), path)
                fallback = _timestamp(
                    document.get("last_updated") or document.get("timestamp"), path
                )
                for value in cast(list[object], document["statements"]):
                    statement = _object(value)
                    vulnerability = _object(statement.get("vulnerability"))
                    identifier = vulnerability.get("name") or vulnerability.get("@id")
                    status = statement.get("status")
                    products = statement.get("products")
                    if (
                        not isinstance(identifier, str) or not identifier.strip()
                        or not isinstance(status, str) or status not in VALID_STATUSES
                        or not isinstance(products, list) or not products
                    ):
                        raise VexError(f"Invalid OpenVEX statement in {path}")
                    timestamp = _timestamp(
                        statement.get("last_updated") or statement.get("timestamp"), path
                    )
                    if timestamp == _MIN_TIME:
                        timestamp = fallback
                    for product in products:
                        product_id = _object(product).get("@id")
                        if not isinstance(product_id, str) or not product_id.strip():
                            raise VexError(f"Invalid OpenVEX product in {path}")
                        key = (identifier.strip().upper(), product_id)
                        if key not in latest or timestamp >= latest[key][0]:
                            latest[key] = (timestamp, status)
    except (ArchiveError, OSError) as exc:
        raise VexError(str(exc)) from exc
    return {key: status for key, (_, status) in latest.items()}
