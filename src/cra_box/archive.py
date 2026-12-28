"""Store and verify CRA release SBOMs and their retention manifest."""

from __future__ import annotations

import calendar
import fcntl
import hashlib
import json
import os
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import cast

from .models import ArchiveReleaseEntry
from .sbom import compute_bytes_sha512


class ArchiveError(ValueError):
    """An archive path, manifest, or release could not be used safely."""


def sanitize_tag_filename(tag: str) -> str:
    """Return the SBOM filename for a single, safe release tag."""
    if (
        not tag.strip()
        or "/" in tag
        or "\\" in tag
        or ".." in tag
        or any(unicodedata.category(char) in {"Cc", "Cs"} for char in tag)
    ):
        raise ArchiveError(f"Unsafe release tag: {tag!r}")
    return f"{tag}.cdx.json"


def _as_utc(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.replace(tzinfo=UTC) if now.utcoffset() is None else now.astimezone(UTC)


def _iso_utc(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


def _reject_symlinks(path: Path) -> None:
    absolute = path.absolute()
    for candidate in (*reversed(absolute.parents), absolute):
        if candidate.is_symlink():
            raise ArchiveError(f"Refusing symlink path: {candidate}")


@contextmanager
def _archive_lock(archive_dir: Path, *, write: bool = False) -> Iterator[None]:
    """Coordinate archive readers and writers without adding a manifest artifact."""
    _reject_symlinks(archive_dir)
    try:
        if write:
            archive_dir.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(archive_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        if write:
            raise ArchiveError(f"Cannot open archive directory {archive_dir}: {exc}") from exc
        yield
        return
    except OSError as exc:
        raise ArchiveError(f"Cannot open archive directory {archive_dir}: {exc}") from exc
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield
    finally:
        os.close(descriptor)


def _read_file(path: Path) -> bytes:
    _reject_symlinks(path)
    if not path.is_file():
        raise ArchiveError(f"Missing or non-regular file: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ArchiveError(f"Cannot read {path}: {exc}") from exc


def _write_atomic(path: Path, content: bytes) -> None:
    _reject_symlinks(path)
    temp_path: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp_path = Path(stream.name)
            stream.write(content)
        _reject_symlinks(path)
        temp_path.replace(path)
    except OSError as exc:
        raise ArchiveError(f"Cannot write {path}: {exc}") from exc
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _json_bytes(value: object) -> bytes:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
    return (text + "\n").encode("utf-8")


def _manifest_entry(value: object) -> ArchiveReleaseEntry:
    if not isinstance(value, dict):
        raise ArchiveError("Expected an object for each archive release")
    record = cast(dict[str, object], value)

    def field(name: str) -> str:
        text = record.get(name)
        if not isinstance(text, str):
            raise ArchiveError(f"Expected a string for manifest field {name!r}")
        return text

    tag = field("tag")
    sbom_path = field("sbom_path")
    if sbom_path != sanitize_tag_filename(tag):
        raise ArchiveError(f"Invalid SBOM path in archive manifest for {tag!r}: {sbom_path!r}")
    supported = record.get("supported", True)
    vex_path = record.get("vex_path")
    if not isinstance(supported, bool) or (vex_path is not None and not isinstance(vex_path, str)):
        raise ArchiveError(f"Invalid supported or vex_path field in archive manifest for {tag!r}")
    return ArchiveReleaseEntry(
        tag=tag,
        commit_sha=field("commit_sha"),
        sbom_path=sbom_path,
        sbom_sha256=field("sbom_sha256"),
        sbom_sha512=field("sbom_sha512"),
        created_at=field("created_at"),
        retention_until=field("retention_until"),
        supported=supported,
        vex_path=vex_path,
    )


def _load_manifest(archive_dir: Path) -> list[ArchiveReleaseEntry]:
    path = archive_dir / "manifest.json"
    _reject_symlinks(path)
    if not path.exists():
        return []
    content = _read_file(path)
    try:
        manifest: object = json.loads(content)
    except ValueError as exc:
        raise ArchiveError(f"Invalid JSON in {path}: {exc}") from exc
    releases: object = manifest.get("releases") if isinstance(manifest, dict) else None
    if not isinstance(releases, list):
        raise ArchiveError(f"Expected a releases list in {path}")
    return [_manifest_entry(record) for record in releases]


def load_archive_manifest(archive_dir: Path) -> list[ArchiveReleaseEntry]:
    """Read the archive manifest, with an empty list for a new archive."""
    with _archive_lock(archive_dir):
        return _load_manifest(archive_dir)


def archive_release(
    archive_dir: Path,
    *,
    tag: str,
    commit_sha: str,
    sbom: dict[str, object],
    supported: bool = True,
    retention_years: int = 10,
    now: datetime | None = None,
) -> ArchiveReleaseEntry:
    """Archive an SBOM and upsert its release metadata in the manifest."""
    filename = sanitize_tag_filename(tag)
    created = _as_utc(now)
    year = created.year + retention_years
    if retention_years < 0 or year > datetime.max.year:
        raise ArchiveError(f"Invalid retention years: {retention_years}")
    last_day = calendar.monthrange(year, created.month)[1]
    expires = created.replace(year=year, day=min(created.day, last_day))
    try:
        content = _json_bytes(sbom)
    except (TypeError, ValueError) as exc:
        raise ArchiveError(f"Cannot encode SBOM for {tag!r}: {exc}") from exc
    entry = ArchiveReleaseEntry(
        tag=tag,
        commit_sha=commit_sha,
        sbom_path=filename,
        sbom_sha256=hashlib.sha256(content).hexdigest(),
        sbom_sha512=compute_bytes_sha512(content),
        created_at=_iso_utc(created),
        retention_until=_iso_utc(expires),
        supported=supported,
    )

    sbom_path = archive_dir / filename
    with _archive_lock(archive_dir, write=True):
        entries = {release.tag: release for release in _load_manifest(archive_dir)}
        previous = entries.get(tag)
        if previous is not None:
            entry = replace(entry, vex_path=previous.vex_path)
        entries[tag] = entry
        manifest = _json_bytes({"releases": [asdict(release) for release in entries.values()]})
        _reject_symlinks(sbom_path)
        previous_bytes = _read_file(sbom_path) if sbom_path.exists() else None
        _write_atomic(sbom_path, content)
        try:
            _write_atomic(archive_dir / "manifest.json", manifest)
        except ArchiveError:
            if previous_bytes is None:
                sbom_path.unlink()
            else:
                _write_atomic(sbom_path, previous_bytes)
            raise
    return entry


def verify_archive_integrity(archive_dir: Path) -> list[str]:
    """Report unreadable SBOMs and mismatches for either recorded hash."""
    errors = []
    try:
        with _archive_lock(archive_dir):
            for entry in _load_manifest(archive_dir):
                try:
                    content = _read_file(archive_dir / entry.sbom_path)
                except ArchiveError as exc:
                    errors.append(f"{entry.tag}: {exc}")
                    continue
                if hashlib.sha256(content).hexdigest() != entry.sbom_sha256:
                    errors.append(f"{entry.tag}: SHA-256 mismatch for {entry.sbom_path}")
                if compute_bytes_sha512(content) != entry.sbom_sha512:
                    errors.append(f"{entry.tag}: SHA-512 mismatch for {entry.sbom_path}")
    except ArchiveError as exc:
        errors.append(str(exc))
    return errors
