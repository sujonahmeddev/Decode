"""Typer CLI for brute-scan.

Precedence: CLI flag > environment variable (BRUTE_SCAN_*) >
config.yaml > built-in default. Everything is overridable, so a run
needs zero config files and zero code edits.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Annotated, Any, Dict, Optional

import typer

from . import __version__
from .engine import Config, run_engine

ENV_PREFIX = "BRUTE_SCAN_"

DEFAULTS: Dict[str, Any] = {
    "url": "",
    "endpoint": "",
    "mode": "auto",
    "user_field": "",
    "pass_field": "",
    "concurrency": 8,
    "delay": 0.0,
    "timeout": 10.0,
    "max_tries": 1_000_000,
    "stop_on_first": 0,
    "users_file": "",
    "passes_file": "",
    "proxy": "",
    "resume": False,
    "dry_run": False,
    "output_dir": "output",
    "web": False,
    "web_port": 8765,
    "ua_rotate": True,
    "log_level": "INFO",
    "backend": "auto",
    "no_rich": False,
    "failure_marker": "",
    "success_marker": "",
    "max_retries": 3,
    "batch_factor": 4,
    "config": "",
    "discover": False,
    "probe": False,
}


def parse_simple_yaml(text: str) -> Dict[str, str]:
    """Tiny flat ``key: value`` YAML subset parser (stdlib only).

    Supports comments, quoted strings, booleans/numbers, and ignores
    nested structures — enough for the documented config.yaml surface
    without adding PyYAML as a dependency.
    """
    out: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip() or ":" not in line:
            continue
        if line.startswith((" ", "\t")):  # nested — not supported
            continue
        key, _, val = line.partition(":")
        key = key.strip().replace("-", "_")
        val = val.strip().strip('"').strip("'")
        out[key] = val
    return out


def _coerce(key: str, value: Any) -> Any:
    """Coerce an env/config string into the type of the builtin default."""
    default = DEFAULTS.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or default is None or isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default, int):
        return int(float(value))
    if isinstance(default, float):
        return float(value)
    return str(value)


def resolve_config(cli_values: Dict[str, Any]) -> Dict[str, Any]:
    """Merge config.yaml < env vars < explicitly-passed CLI flags."""
    cfg_path = cli_values.get("config") or os.environ.get(
        ENV_PREFIX + "CONFIG") or ("config.yaml" if Path("config.yaml").exists() else "")
    cfg: Dict[str, Any] = dict(DEFAULTS)
    if cfg_path and Path(cfg_path).exists():
        try:
            raw = parse_simple_yaml(Path(cfg_path).read_text(encoding="utf-8"))
            for k, v in raw.items():
                if k in DEFAULTS:
                    cfg[k] = _coerce(k, v)
        except OSError:
            pass
    for key in DEFAULTS:
        env_val = os.environ.get(ENV_PREFIX + key.upper())
        if env_val is not None:
            cfg[key] = _coerce(key, env_val)
    for key, val in cli_values.items():
        if val is not None:
            cfg[key] = val
    return cfg


def setup_logging(output_dir: str, level: str) -> None:
    """Log to console AND file simultaneously (never loses history)."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    lvl = getattr(logging, str(level).upper(), logging.INFO)
    root = logging.getLogger("brute_scan")
    root.setLevel(lvl)
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = logging.FileHandler(out / "scanner.log", encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    sh.setLevel(max(lvl, logging.WARNING))  # keep the dashboard clean
    root.addHandler(sh)
    root.propagate = False


app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="brute-scan — cross-platform async login credential testing tool. "
         "Authorized assessments only.",
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"brute-scan {__version__}")
        raise typer.Exit()


@app.command()
def run(
    version: Annotated[Optional[bool], typer.Option(
        "--version", callback=_version_callback, is_eager=True,
        help="Show version and exit.")] = None,
    url: Annotated[Optional[str], typer.Option(help="Target login page URL.")] = None,
    endpoint: Annotated[Optional[str], typer.Option(help="Login POST endpoint (auto-detected if omitted).")] = None,
    mode: Annotated[Optional[str], typer.Option(help="Payload mode: form | json | auto.")] = None,
    user_field: Annotated[Optional[str], typer.Option(help="Username field name override.")] = None,
    pass_field: Annotated[Optional[str], typer.Option(help="Password field name override.")] = None,
    concurrency: Annotated[Optional[int], typer.Option(help="Parallel workers.")] = None,
    delay: Annotated[Optional[float], typer.Option(help="Seconds between attempts per worker.")] = None,
    timeout: Annotated[Optional[float], typer.Option(help="Per-request timeout in seconds.")] = None,
    max_tries: Annotated[Optional[int], typer.Option(help="Total attempts before stopping (default 1000000).")] = None,
    stop_on_first: Annotated[Optional[int], typer.Option(help="Stop after N successes (0 = never stop early).")] = None,
    users_file: Annotated[Optional[str], typer.Option(help="Username wordlist path.")] = None,
    passes_file: Annotated[Optional[str], typer.Option(help="Password wordlist path.")] = None,
    proxy: Annotated[Optional[str], typer.Option(help="HTTP/SOCKS proxy URL.")] = None,
    resume: Annotated[Optional[bool], typer.Option("--resume/--no-resume", help="Resume from checkpoint.")] = None,
    dry_run: Annotated[Optional[bool], typer.Option("--dry-run/--no-dry-run", help="Print resolved target + first 25 combos, send nothing.")] = None,
    output_dir: Annotated[Optional[str], typer.Option(help="Directory for results/logs/checkpoint.")] = None,
    web: Annotated[Optional[bool], typer.Option("--web/--no-web", help="Run the live web dashboard.")] = None,
    web_port: Annotated[Optional[int], typer.Option(help="Web dashboard port (default 8765).")] = None,
    ua_rotate: Annotated[Optional[bool], typer.Option("--ua-rotate/--no-ua-rotate", help="Rotate mobile/desktop User-Agents.")] = None,
    log_level: Annotated[Optional[str], typer.Option(help="DEBUG | INFO | WARNING | ERROR.")] = None,
    backend: Annotated[Optional[str], typer.Option(help="HTTP backend: auto | aiohttp | stdlib.")] = None,
    no_rich: Annotated[Optional[bool], typer.Option("--no-rich/--rich", help="Force plain ANSI output.")] = None,
    failure_marker: Annotated[Optional[str], typer.Option(help="Extra body marker that means FAIL.")] = None,
    success_marker: Annotated[Optional[str], typer.Option(help="Extra body marker that means SUCCESS.")] = None,
    max_retries: Annotated[Optional[int], typer.Option(help="Retries per attempt on 5xx/timeout/429.")] = None,
    config: Annotated[Optional[str], typer.Option(help="Path to config.yaml.")] = None,
    discover: Annotated[Optional[bool], typer.Option(
        "--discover/--no-discover",
        help="Recon mode: fetch the page, parse JS bundles, find login "
             "endpoints and fields, and report them. Works on any URL.")] = None,
    probe: Annotated[Optional[bool], typer.Option(
        "--probe/--no-probe",
        help="With --discover, also POST one dummy credential pair to each "
             "candidate endpoint to learn its response shape.")] = None,
) -> None:
    """Run a credential testing session against one login endpoint."""
    cli_values = {
        "url": url, "endpoint": endpoint, "mode": mode,
        "user_field": user_field, "pass_field": pass_field,
        "concurrency": concurrency, "delay": delay, "timeout": timeout,
        "max_tries": max_tries, "stop_on_first": stop_on_first,
        "users_file": users_file, "passes_file": passes_file, "proxy": proxy,
        "resume": resume, "dry_run": dry_run, "output_dir": output_dir,
        "web": web, "web_port": web_port, "ua_rotate": ua_rotate,
        "log_level": log_level, "backend": backend, "no_rich": no_rich,
        "failure_marker": failure_marker, "success_marker": success_marker,
        "max_retries": max_retries, "config": config,
        "discover": discover, "probe": probe,
    }
    cfg = resolve_config(cli_values)

    if not cfg["url"]:
        typer.secho(
            "error: --url is required (pass --url https://your-authorized-target/login "
            "or set BRUTE_SCAN_URL / url: in config.yaml)",
            fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if cfg["mode"] not in ("form", "json", "auto"):
        typer.secho("error: --mode must be form | json | auto", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if cfg["concurrency"] < 1:
        typer.secho("error: --concurrency must be >= 1", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if cfg["max_tries"] < 1:
        typer.secho("error: --max-tries must be >= 1", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    for f in ("users_file", "passes_file"):
        if cfg[f] and not Path(cfg[f]).exists():
            typer.secho(f"error: {f} not found: {cfg[f]}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)

    if cfg.get("discover"):
        from .recon import run_recon
        report = run_recon(
            cfg["url"],
            timeout=cfg["timeout"],
            proxy=cfg["proxy"],
            probe=bool(cfg.get("probe")),
        )
        typer.echo(report.to_json())
        # Write a markdown-friendly artifact next to the results too.
        try:
            out = Path(cfg["output_dir"])
            out.mkdir(parents=True, exist_ok=True)
            (out / "recon.json").write_text(report.to_json(), encoding="utf-8")
        except OSError:
            pass
        raise typer.Exit(code=0 if report.fetched else 1)

    setup_logging(cfg["output_dir"], cfg["log_level"])
    log = logging.getLogger("brute_scan")
    log.info("brute-scan %s starting", __version__)

    engine_cfg = Config(
        url=cfg["url"], endpoint=cfg["endpoint"], mode=cfg["mode"],
        user_field=cfg["user_field"], pass_field=cfg["pass_field"],
        concurrency=cfg["concurrency"], delay=cfg["delay"],
        timeout=cfg["timeout"], max_tries=cfg["max_tries"],
        stop_on_first=cfg["stop_on_first"], users_file=cfg["users_file"],
        passes_file=cfg["passes_file"], proxy=cfg["proxy"],
        resume=cfg["resume"], dry_run=cfg["dry_run"],
        output_dir=cfg["output_dir"], web=cfg["web"],
        web_port=cfg["web_port"], ua_rotate=cfg["ua_rotate"],
        log_level=cfg["log_level"], max_retries=cfg["max_retries"],
        backend=cfg["backend"], use_rich=not cfg["no_rich"],
        failure_marker=cfg["failure_marker"],
        success_marker=cfg["success_marker"],
    )

    try:
        summary = asyncio.run(run_engine(engine_cfg))
    except KeyboardInterrupt:
        # SIGINT before the loop installed its handler: still a clean exit.
        typer.echo("\ninterrupted; checkpoint saved. Re-run with --resume to continue.")
        raise typer.Exit(code=0)

    if not summary.get("dry_run"):
        typer.echo(
            f"done: {summary['attempted']:,} attempts | "
            f"SUCCESS {summary['success']} | FAIL {summary['fail']} | "
            f"UNKNOWN {summary['unknown']} | ERRORS {summary['errors']} | "
            f"output: {summary['output_dir']}"
        )
    raise typer.Exit(code=0)


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
