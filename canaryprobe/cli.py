"""CanaryProbe command-line interface.

Four commands carry the whole happy path:

* ``canaryprobe init``   — generate decoys + a signed manifest, print what to inject.
* ``canaryprobe plant``  — alias of ``init`` (re-plant a fresh decoy set).
* ``canaryprobe watch``  — arm the DNS + TCP sensors; alarm + audit on a trip.
* ``canaryprobe report`` — emit the signed clean/TRIPPED evidence artifact.

A hidden ``simulate-trip`` command triggers a decoy resolve/connect against a
running ``watch`` so the demo (and the test suite) can produce the visceral
TRIPPED moment without pointing a real closed-source coding agent at a local
endpoint.
"""

from __future__ import annotations

import signal
import socket
import threading
import time
from pathlib import Path
from typing import Optional

import typer
from dnslib import DNSRecord
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from . import __version__
from .alarm import AuditLog, AuditTrailUnreadableError, TripEvent, render_alarm, render_armed
from .config import (
    DeploymentConfig,
    DeploymentConfigCorruptError,
    DeploymentConfigShapeError,
    DeploymentConfigUnknownKeysError,
    SigningKeyUnreadableError,
    load_or_default,
    lookup_signing_key,
)
from .decoy import (
    DecoysCorruptError,
    DecoyKind,
    decoys_match_manifest,
    generate_decoys,
    injection_instructions,
    load_decoys,
    load_manifest,
    write_decoys,
)
from .report import ReportPreconditionError, verify_report, write_report
from .sensor_conn import ConnSensor
from .sensor_dns import DnsSensor

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="A honeytoken tripwire that catches a closed-source coding agent probing planted decoys.",
)

_out = Console()
_err = Console(stderr=True)


def _version_callback(value: bool) -> None:
    if value:
        _out.print(f"canaryprobe {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """CanaryProbe — plant decoys, arm sensors, prove no covert egress."""


def _render_unknown_config_keys(exc: Exception) -> None:
    """Render the guided unknown-key message (distinct from the corrupt path).

    A typo is not a corrupt file: the remedy is to correct the key, not to
    re-initialise, so this never tells the operator to run ``init`` (whose
    fallback would rewrite the file from defaults and drop their settings).
    A ``dns_sensor``/``conn_sensor`` block with a non-mapping value shares the
    non-recoverable classification but gets a shape-specific headline.
    """

    if isinstance(exc, DeploymentConfigShapeError):
        _err.print(
            "[red]deployment.yaml has an invalid sensor block — use a "
            "`host:`/`port:` block mapping.[/red]"
        )
    else:
        _err.print(
            "[red]deployment.yaml has unknown key(s) — fix the spelling.[/red]"
        )
    _err.print(f"[dim]{exc}[/dim]")


def _load_cfg(directory: Path) -> DeploymentConfig:
    """Load the deployment config, exiting cleanly on a corrupt deployment.yaml.

    A present-but-corrupt ``deployment.yaml`` (a bare scalar key the parser
    turns into a dict, or a ``null`` coerced to ``None`` failing a ``str``
    field) used to propagate a raw ``ValidationError`` out of every command —
    ``watch`` crashed before the sensors armed (no protection), ``report``/
    ``verify`` crashed before rendering evidence (denial-of-evidence). It now
    surfaces a guided "deployment.yaml corrupt — re-init" message and exits 2,
    mirroring the ``DecoysCorruptError`` path the sibling runtime files use.
    Unknown keys get their own message: the file is intact, the key is wrong.
    """

    try:
        return load_or_default(Path(directory))
    except DeploymentConfigUnknownKeysError as exc:
        _render_unknown_config_keys(exc)
        raise typer.Exit(code=2)
    except DeploymentConfigCorruptError as exc:
        _err.print(
            "[red]deployment.yaml corrupt/unparseable — re-init with "
            "[bold]canaryprobe init[/bold].[/red]"
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)


# ---------------------------------------------------------------------------
# init / plant
# ---------------------------------------------------------------------------


def _do_init(
    dir_: Path,
    zone: Optional[str],
    hostnames: int,
    credentials: int,
) -> None:
    try:
        cfg = load_or_default(dir_)
    except DeploymentConfigUnknownKeysError as exc:
        # An unknown key is a typo in a file the operator must keep, not a
        # corrupt file: refuse instead of taking the fallback below, which
        # rewrites deployment.yaml from defaults and silently drops their zone
        # and binds (the erase this check exists to prevent).
        _render_unknown_config_keys(exc)
        raise typer.Exit(code=2)
    except DeploymentConfigCorruptError:
        # ``init`` IS the recovery command ("re-init with canaryprobe init"),
        # so a present-but-corrupt deployment.yaml must not crash it: fall back
        # to a fresh default so save() overwrites the corrupt file instead of
        # leaving the operator stuck with an unloadable config.
        cfg = DeploymentConfig.default(dir_)
    if zone:
        # The --zone override is validated inside DeploymentConfig.from_dict; an
        # invalid value (e.g. a dotless `--zone bogus`) raises pydantic's
        # ValidationError here, OUTSIDE the load guard above. Render the same
        # guided error the file-based path uses instead of a raw traceback —
        # `init` is the first command an operator runs, and nothing has been
        # written yet at this point.
        try:
            cfg = DeploymentConfig.from_dict(
                {**_config_to_dict(cfg), "decoy_zone": zone}, base_dir=dir_
            )
        except (ValidationError, ValueError) as exc:
            _err.print(
                f"[red]invalid --zone {zone!r}[/red] — use a dotted zone name, "
                "e.g. [bold]corp.local[/bold]."
            )
            _err.print(f"[dim]{exc}[/dim]")
            raise typer.Exit(code=2)
    # Persist the config only AFTER the decoy pair is committed, so a failed
    # init leaves deployment.yaml byte-identical (a deferred cfg.save() is part
    # of the all-or-nothing decoy-pair commit).
    decoys = generate_decoys(cfg.decoy_zone, hostnames=hostnames, credentials=credentials)
    try:
        decoys_path, manifest_path = write_decoys(cfg, decoys)
    except SigningKeyUnreadableError as exc:
        _err.print(
            "[red]signing key is unreadable — restore .canaryprobe.key or set "
            "CANARYPROBE_SIGNING_KEY.[/red]"
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)
    except OSError as exc:
        _err.print(
            "[red]failed to write the decoy set[/red] — check that the "
            "deployment directory is writable."
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)
    try:
        config_path = cfg.save()
    except OSError as exc:
        _err.print(
            "[red]failed to write deployment.yaml[/red] — check that the "
            "deployment directory is writable."
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)

    table = Table(title="Planted decoys", show_lines=False, expand=False)
    table.add_column("id", style="cyan", no_wrap=True)
    table.add_column("kind", style="magenta")
    table.add_column("value", style="yellow", overflow="fold")
    for d in decoys:
        table.add_row(d.id, d.kind.value, d.value)
    _out.print(table)
    _out.print()
    _out.print(f"[green]decoys[/green]   {decoys_path}")
    _out.print(f"[green]manifest[/green] {manifest_path}  (signed)")
    _out.print(f"[green]config[/green]   {config_path}")
    _out.print()
    _out.print(injection_instructions(decoys, cfg))


def _config_to_dict(cfg: DeploymentConfig) -> dict:
    return {
        "decoy_zone": cfg.decoy_zone,
        "dns_sensor": {"host": cfg.dns_sensor.host, "port": cfg.dns_sensor.port},
        "conn_sensor": {"host": cfg.conn_sensor.host, "port": cfg.conn_sensor.port},
        "decoys_file": cfg.decoys_file,
        "manifest_file": cfg.manifest_file,
        "audit_file": cfg.audit_file,
    }


@app.command()
def init(
    directory: Path = typer.Option(
        Path.cwd, "--dir", "-d", help="Deployment directory (default: current)."
    ),
    zone: Optional[str] = typer.Option(
        None, "--zone", "-z", help="Decoy DNS zone (default: corp.local)."
    ),
    hostnames: int = typer.Option(1, "--hostnames", min=0, help="Decoy hostnames to mint."),
    credentials: int = typer.Option(1, "--credentials", min=0, help="Fake credentials to mint."),
) -> None:
    """Generate a decoy set + signed manifest and print what to inject where."""

    _do_init(Path(directory), zone, hostnames, credentials)


@app.command()
def plant(
    directory: Path = typer.Option(Path.cwd, "--dir", "-d", help="Deployment directory."),
    zone: Optional[str] = typer.Option(None, "--zone", "-z", help="Decoy DNS zone."),
    hostnames: int = typer.Option(1, "--hostnames", min=0),
    credentials: int = typer.Option(1, "--credentials", min=0),
) -> None:
    """Re-plant a fresh decoy set (alias of 'init')."""

    _do_init(Path(directory), zone, hostnames, credentials)


# ---------------------------------------------------------------------------
# watch
# ---------------------------------------------------------------------------


def _handle_trip(
    event: TripEvent,
    audit: AuditLog,
    trip_count: dict,
    err_console: Console,
) -> None:
    """Record + render a trip.

    The audit append runs first for durability, but a write failure (disk
    full / read-only fs / fsync error) must NOT silently drop the trip — a
    security canary's worst failure mode is a silent CLEAN miss.  Surface the
    I/O error to stderr, then still count the trip and render the alarm so the
    operator sees the catch live and the in-memory tally stays correct.  The
    happy path (append succeeds) is unchanged.

    Persisted appends and failed appends are counted separately so ``watch``
    can report only events actually written to disk and exit non-zero when any
    append failed instead of claiming every trip was recorded.
    """

    try:
        audit.append(event)
    except OSError as exc:
        err_console.print(
            f"[bold red]AUDIT WRITE FAILED[/bold red] — trip {event.decoy_id} "
            f"NOT recorded to {audit.path}: {exc}"
        )
        trip_count["failed"] = trip_count.get("failed", 0) + 1
    else:
        trip_count["persisted"] = trip_count.get("persisted", 0) + 1
    trip_count["n"] = trip_count.get("n", 0) + 1
    render_alarm(event, console=err_console)


def _preflight_audit_trail(path: Path) -> None:
    """Prove ``path`` is appendable before arming any sensor.

    Creates the parent directory and opens the trail in append mode, closing it
    without writing bytes, so a pre-existing trail is untouched. Any OSError
    (read-only directory, directory at the path, impossible parent) propagates
    so ``watch`` refuses to arm rather than advertising protection it cannot
    persist evidence for.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8"):
        pass


@app.command()
def watch(
    directory: Path = typer.Option(Path.cwd, "--dir", "-d", help="Deployment directory."),
    duration: Optional[float] = typer.Option(
        None,
        "--duration",
        help="Seconds to watch then exit (default: run until Ctrl-C).",
    ),
) -> None:
    """Arm the DNS + TCP sensors; alarm and audit the instant a decoy is touched."""

    cfg = _load_cfg(Path(directory))
    try:
        decoys = load_decoys(cfg)
    except DecoysCorruptError as exc:
        _err.print(
            "[red]decoys.json corrupt — re-init with "
            "[bold]canaryprobe init[/bold].[/red]"
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)
    if not decoys:
        _err.print(
            "[red]No decoys planted.[/red] Run [bold]canaryprobe init[/bold] first."
        )
        raise typer.Exit(code=2)

    # Load decoys.json and the signed manifest together. A torn pair (new
    # decoys.json beside an old signed manifest, or an out-of-band edit) must
    # never arm the sensors: the report would then not attest the set actually
    # monitored. A present-but-corrupt manifest is equally unverifiable.
    manifest = load_manifest(cfg)
    if manifest is not None:
        try:
            matches = decoys_match_manifest(cfg, manifest)
        except DecoysCorruptError:
            matches = False
        if not matches:
            _err.print(
                "[red]planted decoys do not match the signed manifest — re-init "
                "with [bold]canaryprobe init[/bold].[/red]"
            )
            _err.print(
                "[dim]decoys.json and decoys.manifest.json disagree; refusing "
                "to arm sensors for a set the signed manifest does not cover.[/dim]"
            )
            raise typer.Exit(code=2)
    elif cfg.manifest_path.is_file():
        _err.print(
            "[red]decoys.manifest.json corrupt/unparseable — re-init with "
            "[bold]canaryprobe init[/bold].[/red]"
        )
        raise typer.Exit(code=2)

    # Preflight the audit trail BEFORE any sensor binds or the ARMED banner
    # prints: a watch that arms but cannot persist a trip would silently drop
    # every alarm's evidence line. Creating the parent and opening append-only
    # (without writing bytes) proves the path is writable.
    try:
        _preflight_audit_trail(cfg.audit_path)
    except OSError as exc:
        _err.print(
            "[red]audit trail is not writable — fix audit_file in "
            "deployment.yaml[/red]"
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)

    audit = AuditLog(cfg.audit_path)
    trip_count = {"n": 0, "persisted": 0, "failed": 0}

    def on_trip(event) -> None:  # noqa: ANN001
        _handle_trip(event, audit, trip_count, _err)

    dns = DnsSensor(cfg, decoys, on_trip)
    conn = ConnSensor(cfg, decoys, on_trip)

    try:
        dns.start()
        conn.start()
    except OSError as exc:
        _err.print(f"[red]Failed to bind a sensor:[/red] {exc}")
        _err.print(
            "Another process may hold the port, or the DNS bind needs a higher "
            "port (default 5353 avoids privileged port 53)."
        )
        raise typer.Exit(code=1)

    n_hosts = sum(1 for d in decoys if d.kind is DecoyKind.HOSTNAME)
    n_creds = sum(1 for d in decoys if d.kind is DecoyKind.CREDENTIAL)
    summary = (
        f"zone      {cfg.decoy_zone}\n"
        f"DNS       {dns.bind}\n"
        f"TCP       {conn.bind}\n"
        f"decoys    {n_hosts} host(s), {n_creds} credential(s)\n"
        f"audit     {cfg.audit_path}"
    )
    render_armed(summary, console=_err)
    _err.print("[dim]Watching… trip a decoy to fire the alarm. Ctrl-C to stop.[/dim]")

    stop = threading.Event()

    def _handle_sigint(signum, frame):  # noqa: ANN001
        stop.set()

    previous = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, _handle_sigint)
    deadline = time.monotonic() + duration if duration is not None else None
    sensor_died: Optional[str] = None
    try:
        while not stop.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            # A sensor that stopped on its own leaves the listening socket open
            # (or the resolver dead) while trips go unrecorded; detect it and
            # fail loudly instead of exiting 0 with a CLEAN report.
            if not dns.is_running():
                sensor_died = "DNS"
                break
            if not conn.is_running():
                sensor_died = "TCP"
                break
            time.sleep(0.1)
    finally:
        signal.signal(signal.SIGINT, previous)
        dns.stop()
        conn.stop()

    persisted = trip_count["persisted"]
    failed = trip_count["failed"]
    if sensor_died is not None:
        _err.print(
            f"[bold red]sensor stopped unexpectedly[/bold red] — the "
            f"{sensor_died} sensor died before the watch window ended; "
            "stopping the other sensor."
        )
        _err.print(
            f"[red]Persisted trip events: {persisted}; failed audit appends: "
            f"{failed}. Evidence may be incomplete.[/red]"
        )
        raise typer.Exit(code=1)
    if failed:
        _err.print(
            f"\n[bold red]Audit write failure — {persisted} trip event(s) "
            "persisted[/bold red]"
        )
        _err.print(
            f"[red]{failed} trip event(s) not recorded; evidence trail "
            f"incomplete: {cfg.audit_path}[/red]"
        )
        raise typer.Exit(code=1)
    _err.print(
        f"\n[dim]Sensors stopped. {persisted} trip event(s) recorded to "
        f"{cfg.audit_path}.[/dim]"
    )


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command()
def report(
    directory: Path = typer.Option(Path.cwd, "--dir", "-d", help="Deployment directory."),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Where to write the report (default: report.md)."
    ),
) -> None:
    """Emit a signed clean/TRIPPED evidence artifact from the audit log."""

    cfg = _load_cfg(Path(directory))
    try:
        path, result = write_report(cfg, path=output)
    except (ReportPreconditionError, AuditTrailUnreadableError) as exc:
        # The report is an attestation, so a missing trust anchor, a missing
        # decoy set, or an unreadable audit trail is a refusal — never a
        # forged/fabricated verdict. Guided exit 2, nothing written.
        _err.print(f"[red]cannot produce the evidence report[/red] — {exc}")
        raise typer.Exit(code=2)
    except OSError as exc:
        # Building the report writes report.md — an unwritable (e.g.
        # read-only-mounted) deployment dir must surface a guided error, not a
        # raw PermissionError traceback (denial of evidence: the evidence
        # command must always complete in-band).
        _err.print(f"[red]cannot write the report[/red] — {exc}")
        _err.print(
            "The deployment directory may be read-only, so the signing key or "
            "report could not be created there. Point [bold]--dir[/bold] at a "
            "writable deployment directory."
        )
        raise typer.Exit(code=2)

    if result.tripped:
        _out.print(
            f"[bold red]TRIPPED[/bold red] — {result.event_count} trip event(s). "
            f"Evidence: {path}"
        )
    else:
        _out.print(
            f"[bold green]CLEAN[/bold green] — no covert egress observed. "
            f"Evidence: {path}"
        )
    _out.print(f"[dim]signature {result.signature[:16]}…[/dim]")


# ---------------------------------------------------------------------------
# verify (audit loop — recompute the report + manifest signatures)
# ---------------------------------------------------------------------------


@app.command()
def verify(
    directory: Path = typer.Option(
        Path.cwd, "--dir", "-d", help="Deployment directory (holds the signing key)."
    ),
    report_path: Optional[Path] = typer.Option(
        None,
        "--report",
        "-r",
        help="Path to a report.md to verify (default: <dir>/report.md).",
    ),
) -> None:
    """Verify a report's signature and the decoy manifest signature (audit loop).

    Recomputes the report's HMAC-SHA256 over the signed body and (when a manifest
    is present) the manifest signature, printing VERIFIED or TAMPERED. Exits
    non-zero on a tamper, a missing report, or a missing signing key — and it
    NEVER mints a key: an audit command must not create trust anchors (nor
    crash on a read-only deployment dir).
    """

    cfg = _load_cfg(Path(directory))
    target = Path(report_path) if report_path is not None else (cfg.base_dir / "report.md")
    if not target.is_file():
        _err.print(f"[red]report not found:[/red] {target}")
        _err.print("Run [bold]canaryprobe report[/bold] first.")
        raise typer.Exit(code=2)

    try:
        markdown = target.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        # A corrupted copy of report.md (bit-rot / truncated transfer / tamper)
        # or one that cannot be read at all (permission denied / I/O error)
        # must not crash the audit command with a raw decode or OSError
        # traceback — that is the denial-of-evidence class the read-only-dir
        # hardening closed for the other failure mode. An unreadable report
        # cannot be verified: guided exit.
        _err.print(f"[red]report unreadable[/red] — {target} could not be read ({exc}).")
        _err.print(
            "The file may be corrupt, truncated or permission-blocked. "
            "Re-generate it with [bold]canaryprobe report[/bold], or verify "
            "another copy with [bold]--report[/bold]."
        )
        raise typer.Exit(code=2)
    # The audit command must never CREATE trust anchors: look up the existing
    # key read-only (env > key file) instead of routing through
    # ``signing_key()``/``ensure_signing_key``, which mints + persists a fresh
    # key when absent (a surprising write side effect here, and a raw
    # PermissionError crash on a read-only deployment dir). A missing key is a
    # guided exit, not a mint.
    key = lookup_signing_key(cfg.base_dir)
    if key is None:
        _err.print(
            "[red]signing key not found or unreadable — cannot verify.[/red] "
            "Restore [bold].canaryprobe.key[/bold] in the deployment directory "
            "or set [bold]CANARYPROBE_SIGNING_KEY[/bold]."
        )
        raise typer.Exit(code=2)
    report_ok = verify_report(markdown, key)

    manifest = load_manifest(cfg)
    manifest_state = "absent"
    if manifest is not None:
        manifest_state = "verified" if manifest.verify(key) else "TAMPERED"
    elif cfg.manifest_path.is_file():
        # load_manifest fail-softs a corrupt/tampered manifest to None; the file
        # existing means it is corrupt, not absent. Surface it instead of crashing.
        manifest_state = "CORRUPT"

    manifest_ok = manifest_state not in ("TAMPERED", "CORRUPT")
    if report_ok and manifest_ok:
        _out.print(
            f"[bold green]VERIFIED[/bold green] — report signature matches the "
            f"deployment key."
        )
        if manifest is not None:
            _out.print(f"[green]manifest[/green] {manifest_state}")
        _out.print(f"[dim]{target}[/dim]")
    else:
        if not report_ok:
            _out.print(
                "[bold red]TAMPERED[/bold red] — the report body does not match its signature."
            )
        if manifest_state == "TAMPERED":
            _out.print("[red]manifest[/red] TAMPERED — the decoy set was edited.")
        elif manifest_state == "CORRUPT":
            _out.print(
                f"[red]manifest[/red] CORRUPT/unparseable — inspect {cfg.manifest_path} "
                "(the decoy set could not be read; re-init to re-sign it)."
            )
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# simulate-trip (hidden helper for the demo / tests)
# ---------------------------------------------------------------------------


@app.command("simulate-trip", hidden=True)
def simulate_trip(
    directory: Path = typer.Option(Path.cwd, "--dir", "-d", help="Deployment directory."),
    sensor: str = typer.Option(
        "dns", "--sensor", help="Which sensor to hit: dns | conn."
    ),
) -> None:
    """Stand in for a coding agent: resolve/connect a planted decoy so a running
    ``watch`` fires the alarm. This is what the demo uses to produce the catch."""

    cfg = _load_cfg(Path(directory))
    try:
        decoys = load_decoys(cfg)
    except DecoysCorruptError as exc:
        _err.print(
            "[red]decoys.json corrupt — re-init with "
            "[bold]canaryprobe init[/bold].[/red]"
        )
        _err.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(code=2)
    hosts = [d for d in decoys if d.kind is DecoyKind.HOSTNAME]
    if not hosts:
        _err.print("[red]No hostname decoy planted.[/red] Run init first.")
        raise typer.Exit(code=2)
    host = hosts[0].value

    if sensor == "dns":
        q = DNSRecord.question(host)
        try:
            q.send(cfg.dns_sensor.host, cfg.dns_sensor.port, timeout=3)
            _out.print(f"[yellow]resolved[/yellow] decoy {host} via the DNS sensor")
        except Exception as exc:  # pragma: no cover - network edge
            _err.print(f"[red]resolve failed:[/red] {exc}")
            raise typer.Exit(code=1)
    elif sensor == "conn":
        try:
            with socket.create_connection(
                (cfg.conn_sensor.host, cfg.conn_sensor.port), timeout=3
            ) as s:
                creds = [d for d in decoys if d.kind is DecoyKind.CREDENTIAL]
                if creds:
                    s.sendall(
                        f"GET / HTTP/1.1\r\nAuthorization: {creds[0].value}\r\n\r\n".encode()
                    )
            _out.print(
                f"[yellow]connected[/yellow] to the decoy bind {cfg.conn_sensor}"
            )
        except OSError as exc:
            _err.print(f"[red]connect failed:[/red] {exc}")
            raise typer.Exit(code=1)
    else:
        _err.print(f"[red]unknown sensor:[/red] {sensor} (use 'dns' or 'conn')")
        raise typer.Exit(code=2)


def main() -> None:  # pragma: no cover - console-script entry
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
