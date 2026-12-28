"""Generate editable EU Cyber Resilience Act governance documents."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

from .archive import _archive_lock, _iso_utc, _reject_symlinks, _write_atomic
from .models import SupplierInfo

_ProductClass = Literal["default", "class-i", "class-ii"]
_CRA_LINK = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj"
_CLASS_NAME = {
    "default": "Default",
    "class-i": "Important Class I",
    "class-ii": "Important Class II",
}


def _security_policy(product: str, supplier: str, contact: str) -> str:
    address = quote(contact, safe="@+")
    return f"""# Coordinated Vulnerability Disclosure for {product}

{supplier} handles vulnerability reports under this Coordinated Vulnerability Disclosure
(CVD) policy in line with [EU CRA Annex I Part II]({_CRA_LINK}).

## What to report

Report suspected vulnerabilities in supported releases and their components. Include
the affected version, potential impact, and enough detail to reproduce the issue safely.
Avoid sharing personal data or material that is unnecessary to investigate the report.

## How to reach us

Send reports to [{contact}](mailto:{address}). Use [insert encryption instructions]
for sensitive details. For supported versions, see [insert support lifecycle URL].

## What happens next

We aim to acknowledge reports within [insert target] and provide updates
[insert cadence]. Our security team will assess impact, coordinate with upstream
maintainers when appropriate, and arrange a fix or mitigation for affected users.
We will agree a disclosure timeline with the reporter and publish an advisory with
affected versions, remediation instructions, and credit where agreed.

## Maintenance

- Policy owner [assign role and backup]
- Last reviewed [insert date]
- Internal triage and escalation [link to procedure]
"""


def _classification(product: str, product_class: _ProductClass) -> str:
    return f"""# CRA product classification for {product}

**Provisional classification — {_CLASS_NAME[product_class]}**

- [ ] Record the product boundaries, intended use, core functionality, and dependencies.
- [ ] Confirm scope under Article 2 and check Article 8 and Annex IV for critical products.
- [ ] Check the product's core functionality against both classes in Annex III and
  document the applicable category or the evidence for the default classification.

## Important Class I checklist

- [ ] Identity or privileged access management, authentication, or access control
- [ ] Standalone or embedded browsers, or password managers
- [ ] Malware detection, removal or quarantine, or virtual private networks
- [ ] Network management, or security information and event management (SIEM)
- [ ] Boot managers, public key infrastructure, or certificate issuance software
- [ ] Physical or virtual network interfaces, or operating systems
- [ ] Routers, modems intended for internet connection, or switches
- [ ] Microprocessors, microcontrollers, ASICs or FPGAs with security functionality
- [ ] General-purpose smart home assistants or smart home security products
- [ ] Internet-connected toys with social interaction or location tracking
- [ ] Qualifying health-monitoring wearables or wearables intended for children

## Important Class II checklist

- [ ] Hypervisors or container runtimes for virtualised execution environments
- [ ] Firewalls, intrusion detection systems, or intrusion prevention systems
- [ ] Tamper-resistant microprocessors or microcontrollers

## Default and sign-off

- [ ] Record the default classification if the product is in scope and its core
  functionality matches neither an important nor a critical category.
- [ ] Select the applicable conformity assessment procedure under Article 32.
- [ ] Record the classification rationale, evidence, approver, and review date.
- [ ] Reassess after changes to core functionality, intended use, or applicable rules.

Use the full legal category descriptions and applicable technical descriptions to confirm
the decision. [EU CRA Article 7, Article 8, Annex III and Annex IV]({_CRA_LINK})
"""


def _runbook(product: str, supplier: str) -> str:
    return f"""# ENISA 24h reporting drill for {product}

Run this tabletop exercise with the incident lead, product security, legal, and
communications teams at {supplier}. Assign a primary and backup for each role.

## Scenario

The team learns that attackers are actively exploiting a vulnerability in a component
shipped in a supported release. Record the time of awareness in UTC and preserve the
advisory, affected release evidence, and incident decisions.

## Reporting timeline for an actively exploited vulnerability

- **Within 24h of awareness** — Prepare the early warning for the designated CSIRT and ENISA.
- **Within 72h of awareness** — Prepare the vulnerability notification with product and
  impact details, exploitation information, and available mitigation.
- **Within 14d of a corrective or mitigating measure becoming available** — Prepare the
  final report with severity, impact, available threat actor information, and details of
  the fix or mitigation.

Prepare draft submissions through the ENISA Single Reporting Platform process and
simulate approval and submission. Record the reporting contact, affected EU Member
States where known, evidence of exploitation, and simulated acknowledgements.

## Affected users

Under Article 14(8), prepare timely communications for affected users with actionable
mitigations, update instructions, and a support contact. Record approval and distribution.

## Debrief

- [ ] Compare draft completion times with each reporting deadline.
- [ ] Review the release evidence, impact assessment, and user notice.
- [ ] Assign owners and dates to close gaps in evidence, contacts, and approvals.

[EU CRA Article 14 and Article 16]({_CRA_LINK})
"""


def generate_cra_docs(
    output_dir: Path,
    *,
    product_name: str,
    supplier: SupplierInfo,
    product_class: _ProductClass = "default",
) -> list[Path]:
    """Write the CVD policy, security.txt, classification checklist, and drill runbook."""
    if product_class not in _CLASS_NAME:
        raise ValueError(f"Unknown CRA product class: {product_class!r}")
    product_name = product_name.strip()
    supplier_name = supplier.name.strip()
    if not product_name or not supplier_name:
        raise ValueError("Product and supplier names must be non-empty")
    contact = (supplier.email or "").strip() or "security@example.com"
    host = (
        (urlsplit(supplier.url).hostname if supplier.url else None)
        or contact.rpartition("@")[2]
        or "example.com"
    )
    if any(char.isspace() for char in contact + host):
        raise ValueError("The security contact and hostname must be valid URI components")
    expires = _iso_utc((datetime.now(UTC) + timedelta(days=180)).replace(microsecond=0))
    site = f"https://{host.encode('idna').decode('ascii')}"
    security_txt = (
        f"Contact: mailto:{quote(contact, safe='@+')}\n"
        f"Expires: {expires}\n"
        f"Canonical: {site}/.well-known/security.txt\n"
        f"Policy: {site}/SECURITY.md\n"
    )
    documents = {
        output_dir / "SECURITY.md": _security_policy(product_name, supplier_name, contact),
        output_dir / ".well-known" / "security.txt": security_txt,
        output_dir / "CRA-PRODUCT-CLASSIFICATION.md": _classification(product_name, product_class),
        output_dir / "ENISA-24H-DRILL-RUNBOOK.md": _runbook(product_name, supplier_name),
    }
    for path in documents:
        _reject_symlinks(path)
        if path.exists() and not path.is_file():
            raise ValueError(f"Expected a regular file at {path}")
    with _archive_lock(output_dir, write=True):
        (output_dir / ".well-known").mkdir(exist_ok=True)
        for path, content in documents.items():
            _write_atomic(path, content.encode("utf-8"))
    return list(documents)
