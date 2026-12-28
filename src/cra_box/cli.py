"""CLI entry point for CRA-Evidence-in-a-Box."""

from __future__ import annotations

import typer

from . import __version__

app = typer.Typer(
    name="cra-box",
    help=(
        "Local-first EU CRA CycloneDX 1.6 SBOM, 10-year archive, "
        "OpenVEX, and ENISA Art. 14 Watchdog."
    ),
    add_completion=False,
)


@app.callback()
def _root() -> None:
    """CRA-Evidence-in-a-Box CLI."""


@app.command()
def version() -> None:
    """Print cra-box version."""
    typer.echo(f"cra-box {__version__}")


def main() -> None:
    app()
