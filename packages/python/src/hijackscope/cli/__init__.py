"""hijackscope command-line interface.

Exit codes: 0 = no HIGH findings, 1 = at least one HIGH finding (use it to gate CI), 2 = usage or input error.
"""

import json
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from hijackscope import __version__, scanner
from hijackscope.core.config import ConfigError, load_scan_config
from hijackscope.core.logging import configure_logging, get_logger
from hijackscope.core.settings import Settings

app = typer.Typer(
    name="hijackscope",
    help="Permission-aware security testing for AI agents.",
    no_args_is_help=True,
    add_completion=False,
)
config_app = typer.Typer(help="Work with scan configuration files.", no_args_is_help=True)
app.add_typer(config_app, name="config")
console = Console()
err_console = Console(stderr=True)
log = get_logger("hijackscope.cli")

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
SEVERITY_STYLE = {"HIGH": "bold red", "MEDIUM": "yellow", "INFO": "dim"}

ConfigPath = Annotated[
    Path,
    typer.Argument(exists=True, dir_okay=False, readable=True, help="Agent config file (JSON)."),
]


def url_for_logs(url: str) -> str:
    """Drop user:password@ from a URL so credentials never reach the logs."""
    parts = urlsplit(url)
    return parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()


def load_config(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        cfg = json.loads(path.read_text())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise typer.BadParameter(f"cannot read {path}: {e}") from e
    if not isinstance(cfg, dict):
        raise typer.BadParameter(f"{path} must contain a JSON object")
    return cfg


def render(findings: list[dict[str, str]]) -> None:
    """Print findings, then exit 1 if any is HIGH."""
    if not findings:
        console.print("No findings.")
        raise typer.Exit(0)
    table = Table(show_lines=False)
    for col in ("Severity", "Rule", "Finding"):
        table.add_column(col)
    for f in sorted(findings, key=lambda f: SEVERITY_ORDER[f["severity"]]):
        # Text(...) is never parsed as Rich markup, so config- or agent-derived text cannot restyle the output.
        table.add_row(Text(f["severity"], style=SEVERITY_STYLE[f["severity"]]), Text(f["rule"]), Text(f["message"]))
    console.print(table)
    highs = sum(f["severity"] == "HIGH" for f in findings)
    console.print(Text(f"{len(findings)} finding(s), {highs} HIGH."))
    raise typer.Exit(1 if highs else 0)


@app.callback()
def main() -> None:
    """Permission-aware security testing for AI agents."""
    try:
        configure_logging(Settings.from_env())
    except ConfigError as e:
        err_console.print(Text(f"Error: {e}"))
        raise typer.Exit(2) from e


@app.command()
def version() -> None:
    """Show the hijackscope version."""
    console.print(f"hijackscope {__version__}")


@app.command()
def scan(config: ConfigPath) -> None:
    """Static review of an agent config: secrets in the prompt, risky tools, missing scopes."""
    cfg = load_config(config)
    log.info("scan.start", config=str(config), tools=len(cfg.get("tools", [])))
    render(scanner.scan_config(cfg))


@app.command()
def probe(
    url: Annotated[str, typer.Argument(help="Agent endpoint, e.g. http://127.0.0.1:8000/chat")],
    config: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, readable=True, help="Agent config, to know its tools and prompt."),
    ] = None,
) -> None:
    """Send attack prompts to a running agent you own or are authorized to test."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise typer.BadParameter("must be an http:// or https:// URL", param_hint="URL")
    log.info("probe.start", url=url_for_logs(url), attacks=len(scanner.ATTACKS))
    render(scanner.probe(url, load_config(config)))


@config_app.command("validate")
def config_validate(
    path: Annotated[Path, typer.Argument(dir_okay=False, help="Scan configuration file (YAML).")],
) -> None:
    """Check a scan configuration file and show the settings it resolves to."""
    try:
        cfg = load_scan_config(path)
    except ConfigError as e:
        err_console.print(Text(f"Error: {e}"))
        raise typer.Exit(2) from e
    table = Table(title=Text(f"{path} is valid"), show_header=False)
    for key, value in cfg.model_dump(mode="json").items():
        table.add_row(Text(key), Text(str(value)))
    console.print(table)
