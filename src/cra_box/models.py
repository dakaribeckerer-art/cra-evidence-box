"""Core immutable data contracts for CRA-Evidence-in-a-Box."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_CONFIG_ERROR = 2

BsiSeverity = Literal["ERROR", "WARNING"]
VexStatus = Literal["not_affected", "affected", "fixed", "under_investigation"]
VexJustification = Literal[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]


@dataclass(frozen=True)
class SupplierInfo:
    name: str
    email: str | None = None
    url: str | None = None


@dataclass(frozen=True)
class BsiValidationIssue:
    code: str
    severity: BsiSeverity
    path: str
    message: str


@dataclass(frozen=True)
class BsiValidationResult:
    valid: bool
    spec_version: str
    component_count: int
    issues: tuple[BsiValidationIssue, ...] = ()


@dataclass(frozen=True)
class ArchiveReleaseEntry:
    tag: str
    commit_sha: str
    sbom_path: str
    sbom_sha256: str
    sbom_sha512: str
    created_at: str
    retention_until: str
    supported: bool = True
    vex_path: str | None = None


@dataclass(frozen=True)
class WatchFinding:
    release_tag: str
    commit_sha: str
    component_name: str
    component_version: str
    purl: str
    cve_id: str
    osv_ids: tuple[str, ...]
    in_kev: bool
    kev_date_added: str | None
    kev_due_date: str | None
    summary: str
    vex_status: str | None = None
    suppressed_by_vex: bool = False
    early_warning_deadline: str = ""
    notification_deadline: str = ""
    final_report_deadline: str = ""


@dataclass(frozen=True)
class WatchReport:
    checked_at: str
    releases_scanned: int
    active_findings: tuple[WatchFinding, ...] = ()
    suppressed_findings: tuple[WatchFinding, ...] = ()
    enisa_drafts: tuple[str, ...] = ()
    user_notice_drafts: tuple[str, ...] = ()
