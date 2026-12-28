"""Self-contained two-release EU CRA PoC demo for VHS recording."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), cwd=cwd, text=True, check=False)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="cra-box-demo-") as tmp:
        root = Path(tmp)
        repo = root / "acme-gateway"
        archive = root / "sbom-archive"
        drafts = root / "cra-drafts"
        repo.mkdir()

        # Release v1.0.0 with vulnerable dependency matching CISA KEV + OSV
        (repo / "requirements.txt").write_text(
            "requests==2.31.0\nurllib3==2.2.1\n", encoding="utf-8"
        )
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "demo"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "sec@acme.eu"], cwd=repo, check=True)
        subprocess.run(["git", "add", "requirements.txt"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "release v1.0.0"], cwd=repo, check=True)
        subprocess.run(["git", "tag", "v1.0.0"], cwd=repo, check=True)

        print("==> 1. Build & validate CycloneDX 1.6 SBOM for v1.0.0")
        _run(
            sys.executable, "-m", "cra_box", "build",
            "--dir", str(repo), "--tag", "v1.0.0",
            "--supplier", "Acme GmbH <sec@acme.eu>", "--archive-dir", str(archive),
        )
        _run(sys.executable, "-m", "cra_box", "validate", str(archive / "v1.0.0.cdx.json"))

        # Release v1.1.0 with patched dependency
        (repo / "requirements.txt").write_text(
            "requests==2.32.3\nurllib3==2.2.2\n", encoding="utf-8"
        )
        subprocess.run(["git", "add", "requirements.txt"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "release v1.1.0"], cwd=repo, check=True)
        subprocess.run(["git", "tag", "v1.1.0"], cwd=repo, check=True)

        print("\n==> 2. Build & archive patched release v1.1.0")
        _run(
            sys.executable, "-m", "cra_box", "build",
            "--dir", str(repo), "--tag", "v1.1.0",
            "--supplier", "Acme GmbH <sec@acme.eu>", "--archive-dir", str(archive),
        )

        kev_file = root / "kev.json"
        kev_file.write_text(
            json.dumps(
                {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-35195",
                            "dateAdded": "2026-02-01",
                            "dueDate": "2026-02-22",
                            "shortDescription": "Requests Session cert verification bypass",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        osv_file = root / "osv.json"
        osv_file.write_text(
            json.dumps(
                [
                    {
                        "id": "GHSA-9wx4-h78v-vm56",
                        "aliases": ["CVE-2024-35195"],
                        "summary": (
                            "Requests Session object does not verify certs "
                            "after verify=False"
                        ),
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": "PyPI",
                                    "name": "requests",
                                    "purl": "pkg:pypi/requests",
                                },
                                "versions": ["2.31.0"],
                            }
                        ],
                    }
                ]
            ),
            encoding="utf-8",
        )

        print("\n==> 3. Run Art. 14 KEV/OSV Watchdog across archived releases")
        proc = _run(
            sys.executable, "-m", "cra_box", "watch",
            "--archive", str(archive),
            "--kev-file", str(kev_file),
            "--osv-file", str(osv_file),
            "--drafts-dir", str(drafts),
        )
        draft_names = sorted(p.name for p in drafts.glob("*.md"))
        print(f"\nGenerated ENISA & Art. 14(8) drafts: {', '.join(draft_names)}")
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
