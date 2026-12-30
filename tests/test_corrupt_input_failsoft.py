"""Regression / fuzz tests pinning the corrupt-input fail-soft path (v0.6.0).

These lock the two v0.6.0 fail-soft fixes against the *structural* valid-JSON-
wrong-shape hole the v0.5.0 surfacing itself left open, so a future narrowing of
the broadened except tuples / isinstance guards re-opens the denial-of-evidence
hole loudly here in CI rather than silently in the field.

* ``fix-corrupt-input-failsoft-misses-typeerror-attributeerror`` (audit side +
  manifest side) — a single attacker-tampered ``audit.jsonl`` line holding a
  non-dict JSON value (``null``/``[1]``/``5``/``"x"``/``true``) or a non-dict /
  non-list ``decoys.manifest.json`` value must surface as a corrupt line /
  manifest CORRUPT, never raise ``TypeError``/``AttributeError`` out of
  ``read()``/``build_report``/``verify``.
* ``fix-load-decoys-crash-on-corrupt`` — a corrupt/tampered ``decoys.json``
  must raise the typed :class:`DecoysCorruptError` (rendered by the CLI as
  "decoys.json corrupt — re-init") rather than a raw traceback out of
  ``watch``/``simulate-trip``.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

from canaryprobe.alarm import AuditLog, SensorKind, TripEvent
from canaryprobe.cli import app
from canaryprobe.config import DeploymentConfig
from canaryprobe.decoy import (
    DecoysCorruptError,
    generate_decoys,
    load_decoys,
    load_manifest,
    write_decoys,
)
from canaryprobe.report import build_report, verify_report

runner = CliRunner()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _event(decoy_id="dcy_x", sensor=SensorKind.DNS, value="h.corp.local", ts=None):
    return TripEvent(
        decoy_id=decoy_id,
        sensor=sensor,
        observed_value=value,
        src="127.0.0.1:5555",
        ts=ts or datetime.now(timezone.utc),
    )


# Representative valid-JSON-but-non-dict audit lines plus a malformed-JSON control.
NON_DICT_AUDIT_LINES = ["null", "[1]", "5", '"x"', "true", '[{"decoy_id":"x"}]']
MALFORMED_JSON_LINE = "{{bad json"


# ---------------------------------------------------------------------------
# fix-corrupt-input-failsoft-misses-typeerror-attributeerror — audit side
# ---------------------------------------------------------------------------


def test_audit_log_non_dict_valid_json_lines_are_corrupt_not_crash(tmp_path):
    """Regression for fix-corrupt-input-failsoft-misses-typeerror-attributeerror.

    A valid-JSON-but-non-dict ``audit.jsonl`` line (``null``/``[1]``/``5``/
    ``"x"``/``true``/list-of-non-dict) made ``TripEvent.from_record``'s first
    access ``data["decoy_id"]`` raise ``TypeError`` — not a subclass of the
    v0.5.0 except tuple ``(JSONDecodeError, KeyError, ValueError)`` — so it
    propagated out of ``iter_events`` through ``read()`` -> ``build_report``
    and crashed ``canaryprobe report``/``verify`` with a traceback, BEFORE the
    v0.5.0 corrupt-line tally could fire. With the fix, ``TypeError`` is caught
    and the line is counted corrupt + surfaced, never raised.
    """
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(_event(decoy_id="dcy_good"))
    with open(path, "a", encoding="utf-8") as fh:
        for bad in NON_DICT_AUDIT_LINES:
            fh.write(bad + "\n")
        fh.write(MALFORMED_JSON_LINE + "\n")  # control: malformed JSON, also corrupt

    # iter_events must NOT raise — only the good line is a trip.
    events = log.read()
    assert [e.decoy_id for e in events] == ["dcy_good"]
    # every non-dict line + the malformed line is counted corrupt.
    assert log.count_corrupt() == len(NON_DICT_AUDIT_LINES) + 1
    # the skipped set (iter_corrupt) stays consistent with the counted set.
    assert {raw.strip() for raw in log.iter_corrupt()} == {
        s.strip() for s in NON_DICT_AUDIT_LINES + [MALFORMED_JSON_LINE]
    }


def test_report_surfaces_non_dict_audit_line_as_evidence_incomplete(tmp_path):
    """A non-dict audit line surfaces 'Evidence incomplete' in the signed report
    body rather than crashing ``build_report`` (the read-side denial-of-evidence
    hole the v0.5.0 surfacing was built to close)."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    with open(cfg.audit_path, "a", encoding="utf-8") as fh:
        fh.write("null\n")  # a single valid-JSON-but-non-dict attacker line
    result = build_report(cfg)  # must not raise
    assert result.event_count == 0
    assert result.corrupt_lines == 1
    assert "Evidence incomplete" in result.markdown
    assert "corrupt audit line" in result.markdown.lower()
    assert verify_report(result.markdown, cfg.signing_key()) is True


# ---------------------------------------------------------------------------
# fix-corrupt-input-failsoft-misses-typeerror-attributeerror — manifest side
# ---------------------------------------------------------------------------


NON_DICT_MANIFEST_VALUES = ["null", "5", '"x"']


def test_load_manifest_non_dict_value_returns_none_not_crash(tmp_path):
    """Regression for fix-corrupt-input-failsoft-misses-typeerror-attributeerror
    (manifest side).

    A manifest whose top-level JSON value is a non-dict (``null``/``5``/``"x"``)
    made ``DecoyManifest.from_json``'s first access ``data.get("version", 1)``
    raise ``AttributeError`` — not in the v0.5.0 except tuple
    ``(ValidationError, KeyError, ValueError)`` — so ``load_manifest`` raised
    and ``build_report``/``cli.verify`` crashed instead of rendering manifest
    CORRUPT. With the fix, ``AttributeError`` is caught and ``load_manifest``
    returns ``None`` (manifest CORRUPT).
    """
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    for bad in NON_DICT_MANIFEST_VALUES:
        cfg.manifest_path.write_text(bad, encoding="utf-8")
        assert load_manifest(cfg) is None


@pytest.mark.parametrize("bad_decoys", [None, 5], ids=["decoys_null", "decoys_int"])
def test_load_manifest_non_list_decoys_returns_none_not_crash(tmp_path, bad_decoys):
    """A dict manifest whose ``decoys`` is a non-iterable (``null``/``5``) raises
    ``TypeError`` in the ``[Decoy.from_dict(d) for d in data["decoys"]]``
    comprehension — caught after the fix, surfaced as manifest CORRUPT."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    payload = {
        "version": 1,
        "zone": "corp.local",
        "created_at": "2026-01-01T00:00:00Z",
        "decoys": bad_decoys,
    }
    cfg.manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_manifest(cfg) is None


def test_load_manifest_list_of_non_dict_decoys_returns_none_not_crash(tmp_path):
    """A ``decoys`` list of non-dict elements (``[1,2]``) makes
    ``Decoy.from_dict(1)`` raise ``TypeError`` (``1["id"]``) — caught after the
    fix, surfaced as manifest CORRUPT."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    payload = {
        "version": 1,
        "zone": "corp.local",
        "created_at": "2026-01-01T00:00:00Z",
        "decoys": [1, 2],
    }
    cfg.manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_manifest(cfg) is None


def test_report_non_dict_manifest_surfaced_as_corrupt_not_crash(tmp_path):
    """A non-dict manifest value surfaces 'manifest CORRUPT' in the signed report
    body rather than crashing ``build_report`` (denial-of-evidence on a tampered
    manifest)."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    cfg.manifest_path.write_text("null", encoding="utf-8")
    result = build_report(cfg)  # must not raise
    assert result.manifest_corrupt is True
    assert "manifest CORRUPT" in result.markdown
    assert "Evidence incomplete" in result.markdown
    assert verify_report(result.markdown, cfg.signing_key()) is True


# ---------------------------------------------------------------------------
# fix-load-decoys-crash-on-corrupt — typed error + CLI surfacing
# ---------------------------------------------------------------------------


CORRUPT_DECOYS_JSON_CASES = [
    # (id, file content)
    ("malformed_json", "{not valid json"),
    (
        "decoy_missing_id",
        json.dumps(
            {
                "zone": "z",
                "decoys": [
                    {
                        "kind": "hostname",
                        "value": "h.z",
                        "planted_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ),
    ),
    (
        "decoy_missing_kind",
        json.dumps(
            {
                "zone": "z",
                "decoys": [
                    {
                        "id": "dcy_x",
                        "value": "h.z",
                        "planted_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ),
    ),
    (
        "decoy_missing_value",
        json.dumps(
            {
                "zone": "z",
                "decoys": [
                    {
                        "id": "dcy_x",
                        "kind": "hostname",
                        "planted_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ),
    ),
    ("non_list_decoys_null", json.dumps({"zone": "z", "decoys": None})),
    ("non_list_decoys_int", json.dumps({"zone": "z", "decoys": 5})),
    ("non_dict_element", json.dumps({"zone": "z", "decoys": [1, 2]})),
    ("non_dict_top_level_list", "[1, 2, 3]"),
    ("non_dict_top_level_null", "null"),
    ("non_dict_top_level_int", "5"),
]


@pytest.mark.parametrize(
    "content",
    [c[1] for c in CORRUPT_DECOYS_JSON_CASES],
    ids=[c[0] for c in CORRUPT_DECOYS_JSON_CASES],
)
def test_load_decoys_corrupt_raises_typed_error(tmp_path, content):
    """Regression for fix-load-decoys-crash-on-corrupt.

    ``load_decoys`` had zero error handling; a corrupt/tampered ``decoys.json``
    raised an uncaught ``JSONDecodeError``/``KeyError``/``TypeError``/
    ``ValueError``/``AttributeError`` that propagated out of ``canaryprobe
    watch`` (cli.py:195) and ``simulate-trip`` (cli.py:373) as a raw traceback —
    sensors never armed. With the fix it raises the typed
    :class:`DecoysCorruptError` the CLI renders as "decoys.json corrupt — re-init".
    """
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))  # a valid base + signing key
    cfg.decoys_path.write_text(content, encoding="utf-8")
    with pytest.raises(DecoysCorruptError):
        load_decoys(cfg)


def test_load_decoys_missing_file_returns_empty_not_corrupt(tmp_path):
    """Control: an ABSENT ``decoys.json`` is a genuine fresh install → ``[]``,
    NOT the typed corrupt error. Guards against over-broadening (a present-but-
    corrupt file must raise; an absent file must not)."""
    cfg = DeploymentConfig.default(tmp_path)
    assert not cfg.decoys_path.is_file()
    assert load_decoys(cfg) == []


def test_watch_corrupt_decoys_json_surfaces_reinit_not_crash(tmp_path):
    """``canaryprobe watch`` with a corrupt ``decoys.json`` prints a guided
    'decoys.json corrupt — re-init' message and exits (code 2) instead of
    crashing with a raw traceback before the sensors arm."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    cfg.decoys_path.write_text("{not valid json", encoding="utf-8")
    # --duration 0 is a hang-safety; the corrupt path exits before any sensor binds.
    result = runner.invoke(app, ["watch", "--dir", str(tmp_path), "--duration", "0"])
    assert result.exit_code == 2
    out = (result.stdout or "") + (result.stderr or "")
    assert "decoys.json corrupt" in out
    assert "re-init" in out.lower()


def test_simulate_trip_corrupt_decoys_json_surfaces_reinit_not_crash(tmp_path):
    """``canaryprobe simulate-trip`` with a corrupt ``decoys.json`` prints the
    guided 're-init' message and exits (code 2) instead of crashing."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    cfg.decoys_path.write_text('{"zone":"z","decoys":[1,2]}', encoding="utf-8")
    result = runner.invoke(app, ["simulate-trip", "--dir", str(tmp_path)])
    assert result.exit_code == 2
    out = (result.stdout or "") + (result.stderr or "")
    assert "decoys.json corrupt" in out
    assert "re-init" in out.lower()


# ---------------------------------------------------------------------------
# v0.11.0 — the UNDECODABLE-BYTE dimension of the same fail-soft
# ---------------------------------------------------------------------------
#
# fix-corrupt-input-failsoft-misses-typeerror-attributeerror (v0.6.0) pinned the
# valid-JSON-wrong-SHAPE dimension. A file whose BYTES are not decodable UTF-8 is
# the other corruption dimension the v0.5.0/v0.6.0 tally never reached: the audit
# reader decodes lazily at the `for raw in fh` statement, OUTSIDE the per-line
# except tuple, so one bad byte raised UnicodeDecodeError out of read()/
# count_corrupt() and crashed report/verify before the tally could fire.
# fix-audit-log-undecodable-byte-crash reads the trail with errors="replace", so
# a bad byte folds into the counted-corrupt path and a valid-JSON line carrying a
# replaced byte still parses (no trip is dropped).

#: A line whose bytes are not valid UTF-8 (bit-rot / partial write / tamper).
UNDECODABLE_AUDIT_LINE = b"\xff\xfe\x00bad\n"


def test_audit_log_undecodable_byte_line_is_corrupt_not_crash(tmp_path):
    """Regression for fix-audit-log-undecodable-byte-crash.

    Appending one undecodable byte to ``audit.jsonl`` used to raise
    ``UnicodeDecodeError`` from ``alarm.py:138`` (``for raw in fh``) — outside the
    per-line except tuple — so ``read()``/``count_corrupt()`` raised and
    ``canaryprobe report``/``verify`` died with a traceback before the v0.5.0
    corrupt-line tally could surface anything. With the fix the bad line is
    counted corrupt and never raised.
    """
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(_event(decoy_id="dcy_good"))
    with open(path, "ab") as fh:
        fh.write(UNDECODABLE_AUDIT_LINE)

    events = log.read()  # must not raise
    assert [e.decoy_id for e in events] == ["dcy_good"]
    assert log.count_corrupt() == 1


def test_report_surfaces_undecodable_audit_line_as_evidence_incomplete(tmp_path):
    """The security property: an undecodable audit line surfaces 'Evidence
    incomplete' in the signed report body rather than crashing ``build_report``
    (denial-of-evidence on a degraded evidence dir)."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    with open(cfg.audit_path, "ab") as fh:
        fh.write(UNDECODABLE_AUDIT_LINE)
    result = build_report(cfg)  # must not raise
    assert result.event_count == 0
    assert result.corrupt_lines == 1
    assert "Evidence incomplete" in result.markdown
    assert "corrupt audit line" in result.markdown.lower()
    assert verify_report(result.markdown, cfg.signing_key()) is True


def test_audit_log_valid_json_line_with_undecodable_byte_still_counted_as_trip(tmp_path):
    """Guard: replacing the undecodable byte must not DROP a real trip. A
    well-formed JSON line carrying one bad byte still parses after the fix, so it
    is counted as a trip (not silently skipped as corrupt) — the fix must not
    trade a crash for a silent CLEAN."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    good = json.dumps(_event(decoy_id="dcy_x").to_record(), sort_keys=True)
    # a valid JSON line whose observed_value carries one undecodable byte
    line_with_bad_byte = good.encode("utf-8").replace(
        b"h.corp.local", b"h.corp.local\xff"
    )
    with open(path, "wb") as fh:
        fh.write(good.encode("utf-8") + b"\n")
        fh.write(line_with_bad_byte + b"\n")

    events = log.read()  # must not raise
    assert [e.decoy_id for e in events] == ["dcy_x", "dcy_x"]
    assert log.count_corrupt() == 0


def test_verify_cli_undecodable_report_md_exits_guided_not_traceback(tmp_path):
    """Regression for fix-verify-report-key-read-undecodable-byte-crash (report.md).

    ``cli.verify`` read report.md with a strict UTF-8 decode (cli.py:378), so a
    corrupted copy raised ``UnicodeDecodeError`` out of the audit command instead
    of the guided exit the v0.10.0 hardening established."""
    init = runner.invoke(app, ["init", "--dir", str(tmp_path)])
    assert init.exit_code == 0
    report = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    assert report.exit_code == 0
    with open(tmp_path / "report.md", "ab") as fh:
        fh.write(b"\xff\xfe\n")

    result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "unreadable" in out.lower()
    assert "Traceback" not in out


def test_verify_cli_undecodable_signing_key_exits_guided_not_traceback(tmp_path):
    """Regression for fix-verify-report-key-read-undecodable-byte-crash (key file).

    ``lookup_signing_key`` read ``.canaryprobe.key`` with a strict UTF-8 decode
    (config.py:338), so a corrupted key file raised ``UnicodeDecodeError`` out of
    ``canaryprobe verify`` — denial-of-evidence on the audit command — instead of
    the guided "signing key not found" exit. The unreadable key must also not be
    replaced: verify never writes."""
    init = runner.invoke(app, ["init", "--dir", str(tmp_path)])
    assert init.exit_code == 0
    report = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    assert report.exit_code == 0
    key_path = tmp_path / ".canaryprobe.key"
    key_path.write_bytes(b"\xff\xfe\xff")

    result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "signing key" in out.lower()
    assert "Traceback" not in out
    # the corrupt key file is left as-is (no mint, no overwrite)
    assert key_path.read_bytes() == b"\xff\xfe\xff"


def test_report_cli_undecodable_signing_key_exits_guided_not_traceback(tmp_path):
    """``canaryprobe report`` reaches ``ensure_signing_key`` (config.py:297) to
    sign, so an undecodable key file crashed it with a raw ``UnicodeDecodeError``
    traceback — the report CLI's guard catches ``OSError`` only. It must surface a
    guided error (exit 2) instead, and must NOT silently re-mint the key."""
    init = runner.invoke(app, ["init", "--dir", str(tmp_path)])
    assert init.exit_code == 0
    key_path = tmp_path / ".canaryprobe.key"
    key_path.write_bytes(b"\xff\xfe\xff")

    result = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "signing key" in out.lower()
    assert "Traceback" not in out
    assert key_path.read_bytes() == b"\xff\xfe\xff"  # not re-minted


# ---------------------------------------------------------------------------
# v0.13.0 — torn-tail append boundary (fix-audit-torn-tail-append)
# ---------------------------------------------------------------------------
#
# A crash / disk-full can leave the last audit line without a trailing newline.
# Appending straight onto that fragment merged the next real TRIPPED record into
# one unparseable physical line, so read() yielded 0 events and the new trip was
# irreversibly lost (report then signed CLEAN with only a generic corrupt-line
# warning). append() now terminates a torn tail before writing the new event.

TORN_AUDIT_LINE = (
    '{"decoy_id":"dcy_old","sensor":"dns","observed_value":"h.corp.local",'
    '"src":"127.0.0.1:5555","ts":"2026-01-01T00:00:00+00:00","verdict":"TRI'
)


def test_append_after_torn_final_line_records_new_event(tmp_path):
    """Appending after a torn final line (no trailing newline) must keep the
    torn fragment on its own corrupt line and record the new event."""
    path = tmp_path / "audit.jsonl"
    path.write_text(TORN_AUDIT_LINE, encoding="utf-8")
    log = AuditLog(path)

    log.append(_event(decoy_id="dcy_new"))

    assert [e.decoy_id for e in log.read()] == ["dcy_new"]
    assert log.count() == 1
    assert log.count_corrupt() == 1
    lines = path.read_text(encoding="utf-8").split("\n")
    assert lines[0] == TORN_AUDIT_LINE
    assert json.loads(lines[1])["decoy_id"] == "dcy_new"
    assert lines[-1] == ""  # file ends on the newline boundary


def test_append_after_terminated_torn_line_control(tmp_path):
    """Control: the identical torn seed WITH a trailing newline yields the same
    event and corrupt count — isolating the missing boundary as the cause."""
    path = tmp_path / "audit.jsonl"
    path.write_text(TORN_AUDIT_LINE + "\n", encoding="utf-8")
    log = AuditLog(path)

    log.append(_event(decoy_id="dcy_new"))

    assert [e.decoy_id for e in log.read()] == ["dcy_new"]
    assert log.count() == 1
    assert log.count_corrupt() == 1
    lines = path.read_text(encoding="utf-8").split("\n")
    assert lines[0] == TORN_AUDIT_LINE
    assert json.loads(lines[1])["decoy_id"] == "dcy_new"


def test_append_to_empty_or_terminated_trail_adds_no_blank_line(tmp_path):
    """A normal append to an empty or newline-terminated trail writes no extra
    blank line: exactly one parseable line per event."""
    empty_path = tmp_path / "empty.jsonl"
    empty_log = AuditLog(empty_path)
    empty_log.append(_event(decoy_id="dcy_1"))
    assert empty_path.read_text(encoding="utf-8").count("\n") == 1

    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(_event(decoy_id="dcy_1"))
    log.append(_event(decoy_id="dcy_2"))
    text = path.read_text(encoding="utf-8")
    assert text.count("\n") == 2
    assert "\n\n" not in text
    assert [e.decoy_id for e in log.read()] == ["dcy_1", "dcy_2"]
    assert log.count_corrupt() == 0


# ---------------------------------------------------------------------------
# v0.13.0 — lone-surrogate JSON string (fix-audit-lone-surrogate-corrupt)
# ---------------------------------------------------------------------------
#
# json.loads accepts a lone-surrogate escape and returns a str that cannot be
# encoded to UTF-8; pydantic accepts it, so the event reached _sign's
# body.encode("utf-8") and crashed report with UnicodeEncodeError while
# count_corrupt() stayed 0. The parse boundary now rejects it as a corrupt line
# so both read passes agree.

LONE_SURROGATE_AUDIT_LINE = (
    '{"decoy_id":"dcy_bad","sensor":"dns",'
    '"observed_value":"h\\ud800.corp.local","src":"127.0.0.1:5555",'
    '"ts":"2026-01-01T00:00:00+00:00","verdict":"TRIPPED"}\n'
)


def test_audit_log_lone_surrogate_line_is_corrupt_not_crash(tmp_path):
    """A pure-ASCII audit line whose observed_value is the JSON escape
    ``\\ud800`` yields 0 events and is counted corrupt — never an uncaught
    UnicodeEncodeError."""
    path = tmp_path / "audit.jsonl"
    path.write_text(LONE_SURROGATE_AUDIT_LINE, encoding="ascii")
    log = AuditLog(path)

    assert log.read() == []
    assert log.count() == 0
    assert log.count_corrupt() == 1
    assert [raw for raw in log.iter_corrupt()] == [
        LONE_SURROGATE_AUDIT_LINE.strip()
    ]


def test_report_cli_lone_surrogate_line_surfaces_evidence_incomplete(tmp_path):
    """``canaryprobe report`` on a lone-surrogate line exits 0, writes a signed
    report.md flagged 'Evidence incomplete — 1 corrupt audit line(s) were
    skipped', and prints no traceback."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    cfg.audit_path.write_text(LONE_SURROGATE_AUDIT_LINE, encoding="ascii")

    result = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 0, out
    assert "Traceback" not in out
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Evidence incomplete" in markdown
    assert "1 corrupt audit line(s) were skipped" in markdown
    assert verify_report(markdown, cfg.signing_key()) is True


def test_report_lone_surrogate_control_valid_trip_still_tripped(tmp_path):
    """Control: a normal valid trip line still yields 1 event, 0 corrupt, a
    TRIPPED report and a verifying signature."""
    cfg = DeploymentConfig.default(tmp_path)
    write_decoys(cfg, generate_decoys("corp.local"))
    log = AuditLog(cfg.audit_path)
    log.append(_event(decoy_id="dcy_good"))

    result = build_report(cfg)
    assert result.event_count == 1
    assert result.verdict == "TRIPPED"
    assert result.corrupt_lines == 0
    assert verify_report(result.markdown, cfg.signing_key()) is True


