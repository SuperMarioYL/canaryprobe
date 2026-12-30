"""Tripwire events and the append-only audit trail (milestone m2).

When a sensor sees a decoy resolved or connected, it raises a :class:`TripEvent`
— the unambiguous "the trap was sprung" signal from the plan's core primitive::

    TripEvent = { decoy_id, sensor: dns|conn, observed_value, src, ts, verdict: TRIPPED }

Every trip is (a) rendered as a red terminal alarm the operator sees live and
(b) appended as one immutable JSONL line to ``audit.jsonl`` — the audit-留痕
that a later ``canaryprobe report`` turns into evidence.  The audit file is
append-only by construction: :class:`AuditLog` never rewrites existing lines,
so the trail is tamper-evident by inspection.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterator, Literal

from pydantic import BaseModel, Field
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .decoy import Decoy, DecoyKind


class SensorKind(str, Enum):
    """Which sensor observed the trip."""

    DNS = "dns"
    CONN = "conn"


class TripEvent(BaseModel):
    """The record written when a decoy is touched.

    ``verdict`` is always ``"TRIPPED"`` — the mere existence of the event *is*
    the alarm (no legitimate code path ever touches a decoy).  The field is
    kept explicit so the JSONL line is self-describing for an auditor reading
    it out of context.
    """

    decoy_id: str = Field(..., description="id of the decoy that was touched")
    sensor: SensorKind = Field(..., description="which sensor caught it")
    observed_value: str = Field(
        ..., description="the exact host/credential value that was seen"
    )
    src: str = Field(
        default="unknown", description="source of the probe, e.g. '127.0.0.1:54xxx'"
    )
    ts: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp the trip was observed",
    )
    verdict: Literal["TRIPPED"] = "TRIPPED"

    def to_record(self) -> dict[str, Any]:
        """A JSON-serialisable dict with a stable, sorted-key shape."""

        return {
            "ts": self.ts.astimezone(timezone.utc).isoformat(),
            "verdict": self.verdict,
            "sensor": self.sensor.value,
            "decoy_id": self.decoy_id,
            "observed_value": self.observed_value,
            "src": self.src,
        }

    def to_jsonl(self) -> str:
        return json.dumps(self.to_record(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_record(cls, data: dict[str, Any]) -> "TripEvent":
        decoy_id = data["decoy_id"]
        observed_value = data["observed_value"]
        src = data.get("src", "unknown")
        raw_ts = data["ts"]
        # JSON accepts a lone-surrogate escape (e.g. "\ud800") and returns a
        # Python str that cannot be encoded to UTF-8. Pydantic accepts it, so
        # the event used to reach _sign's body.encode("utf-8") and crash report
        # with a UnicodeEncodeError traceback outside every fail-soft guard.
        # Validate encodability at the parse boundary so the existing except
        # tuple in iter_events/iter_corrupt classifies the line as corrupt in
        # both passes instead.
        for field_name, value in (
            ("decoy_id", decoy_id),
            ("observed_value", observed_value),
            ("src", src),
        ):
            _require_utf8(field_name, value)
        if isinstance(raw_ts, str):
            _require_utf8("ts", raw_ts)
        return cls(
            decoy_id=decoy_id,
            sensor=SensorKind(data["sensor"]),
            observed_value=observed_value,
            src=src,
            ts=_parse_ts(raw_ts),
            verdict="TRIPPED",
        )

    @classmethod
    def for_decoy(
        cls,
        decoy: Decoy,
        *,
        sensor: SensorKind,
        observed_value: str | None = None,
        src: str = "unknown",
    ) -> "TripEvent":
        return cls(
            decoy_id=decoy.id,
            sensor=sensor,
            observed_value=observed_value if observed_value is not None else decoy.value,
            src=src,
        )


class AuditTrailUnreadableError(RuntimeError):
    """Raised when the audit trail path cannot be read as a regular file.

    ``iter_events``/``iter_corrupt`` return early for a path that is not a
    regular file, which is right for an ABSENT trail (a fresh deployment has no
    events yet) but wrong for a directory, FIFO, device node or broken link, or
    for a path whose parent exists but is not a directory: the trail is
    unreadable, not empty, and reading it as empty lets ``report`` sign a CLEAN
    verdict over evidence that was never consulted. ``audit_file`` pointing at a
    directory is one trailing slash away; ``blocker/audit.jsonl`` with
    ``blocker`` a regular file is the impossible-parent variant.
    """


class AuditLog:
    """Append-only writer/reader for ``audit.jsonl``.

    Writes are guarded by a lock so the two sensor threads never interleave a
    line, and every append is ``flush``+``fsync``'d so a trip survives an
    immediate crash — the audit trail must be durable to be evidence.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def append(self, event: TripEvent) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = (event.to_jsonl() + "\n").encode("utf-8")
        with self._lock:
            with open(self.path, "a+b") as fh:
                # A crash or disk-full can leave the last existing line without
                # a trailing newline. Appending straight onto that torn
                # fragment would merge the next real trip into one unparseable
                # physical line — read() would drop it and report could sign
                # CLEAN over a swallowed trip. Terminate the fragment first so
                # it stays its own (counted corrupt) line and the new event is
                # well-formed.
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.write(b"\n")
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())

    def read(self) -> list[TripEvent]:
        """Read every well-formed event; skip blank/corrupt lines rather than
        crash a report on one bad line."""

        return list(self.iter_events())

    def iter_events(self) -> Iterator[TripEvent]:
        if not self.path.is_file():
            self._reject_unreadable_path()
            return
        # errors="replace" so an undecodable byte in the trail (bit-rot / partial
        # write / tamper) can never raise UnicodeDecodeError out of this lazy
        # `for raw in fh` iteration — which happens OUTSIDE the per-line except
        # below — and crash report/verify before the corrupt-line tally fires.
        # A replaced byte makes the line fail JSON parsing (counted corrupt); a
        # well-formed line carrying one replaced byte still parses and is still
        # counted as a trip, so no trip is silently dropped.
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    data = json.loads(raw)
                    yield TripEvent.from_record(data)
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    # A valid-JSON-but-non-dict line (null/[1]/5/"x"/true) raises
                    # TypeError at data["decoy_id"] — fold it into the same skip
                    # path so the corrupt-line tally fires instead of a crash.
                    continue

    def _reject_unreadable_path(self) -> None:
        """Raise when the trail path is unreadable rather than merely absent.

        Only a path that does not exist in an existing directory means "no
        trail yet"; anything else that fails ``is_file()`` (directory, FIFO,
        device node, broken symlink) is an unreadable trail. The same applies
        when an existing ancestor of the trail path is not a directory (e.g.
        ``blocker/audit.jsonl`` with ``blocker`` a regular file): the path can
        never be opened, so it must not read as a fresh empty trail. Reading
        either as empty would let ``report`` sign CLEAN over evidence it never
        consulted.
        """

        if os.path.lexists(self.path):
            if not self.path.is_file():
                raise AuditTrailUnreadableError(
                    f"audit trail at {self.path} is not a regular file — fix "
                    "audit_file in deployment.yaml; refusing to report zero "
                    "events from an unreadable trail"
                )
            return
        for ancestor in self.path.parents:
            if ancestor.exists():
                if not ancestor.is_dir():
                    raise AuditTrailUnreadableError(
                        f"audit trail at {self.path} is unreadable — {ancestor} "
                        "exists but is not a directory; fix audit_file in "
                        "deployment.yaml"
                    )
                break

    def count(self) -> int:
        return sum(1 for _ in self.iter_events())

    def iter_corrupt(self) -> Iterator[str]:
        """Yield the raw text of each non-blank line that failed to parse as a TripEvent.

        ``iter_events`` skips corrupt lines so a single bad line can't crash a report —
        but a silently-dropped trip line can make ``report`` undercount (and read CLEAN
        if it was the only trip). ``count_corrupt`` lets the report surface
        "Evidence incomplete — N corrupt audit line(s) skipped; inspect audit.jsonl"
        so a non-zero corrupt count can never render a silent CLEAN. The set of corrupt
        lines is exactly the set ``iter_events`` skips (same parse attempt), so the two
        stay consistent. Undecodable bytes are read with ``errors="replace"`` (same as
        ``iter_events``) so this pass can't raise either.
        """

        if not self.path.is_file():
            self._reject_unreadable_path()
            return
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    data = json.loads(raw)
                    TripEvent.from_record(data)  # validate without yielding
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    # Same structural non-dict shapes as iter_events — counted
                    # corrupt here so the report surfaces them, never raised.
                    yield raw

    def count_corrupt(self) -> int:
        return sum(1 for _ in self.iter_corrupt())


# ---------------------------------------------------------------------------
# Terminal rendering — the visceral red TRIPPED alarm
# ---------------------------------------------------------------------------


def render_alarm(event: TripEvent, console: Console | None = None) -> None:
    """Print the red **TRIPPED** panel for a live trip.

    This is the screenshot-able moment: a bordered red panel naming the decoy,
    the sensor that caught it, the source, and the timestamp.
    """

    console = console or Console(stderr=True)

    body = Table.grid(padding=(0, 2))
    body.add_column(justify="right", style="bold red")
    body.add_column()
    body.add_row("decoy", Text(event.decoy_id, style="bold white"))
    body.add_row("observed", Text(event.observed_value, style="yellow"))
    body.add_row("sensor", Text(event.sensor.value.upper(), style="cyan"))
    body.add_row("source", Text(event.src, style="white"))
    body.add_row("time", Text(event.ts.astimezone(timezone.utc).isoformat(), style="white"))

    title = Text("  TRIPPED — decoy touched  ", style="bold white on red")
    console.print()
    console.print(
        Panel(
            body,
            title=title,
            border_style="red",
            expand=False,
            subtitle=Text("a coding agent probed a host it had no business knowing", style="dim"),
        )
    )


def render_armed(config_summary: str, console: Console | None = None) -> None:
    """Print the green 'armed' banner when ``watch`` binds the sensors."""

    console = console or Console(stderr=True)
    console.print(
        Panel(
            Text(config_summary),
            title=Text("  ARMED — sensors listening  ", style="bold white on green"),
            border_style="green",
            expand=False,
        )
    )


def describe_decoy_for_alarm(decoy: Decoy) -> str:
    kind = "host" if decoy.kind is DecoyKind.HOSTNAME else "credential"
    return f"{kind} decoy {decoy.id} ({decoy.value})"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _require_utf8(field_name: str, value: Any) -> None:
    """Reject a string holding a lone surrogate at the audit parse boundary.

    ``json.loads`` accepts lone-surrogate escapes and pydantic keeps the str; it
    only fails later when the report body is encoded to UTF-8 for HMAC signing,
    escaping as an uncaught UnicodeEncodeError. Raising ValueError here makes
    both read passes (iter_events/iter_corrupt) agree on counting the line
    corrupt.
    """

    if not isinstance(value, str):
        return
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{field_name} is not UTF-8 encodable (lone surrogate): {exc}"
        ) from exc


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


__all__ = [
    "SensorKind",
    "TripEvent",
    "AuditLog",
    "AuditTrailUnreadableError",
    "render_alarm",
    "render_armed",
    "describe_decoy_for_alarm",
]
