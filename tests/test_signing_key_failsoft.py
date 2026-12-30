"""Regressions for fix-signing-key-mint-crash-on-readonly-audit-path (v0.10.0).

At v0.9.0, ``canaryprobe verify`` routed its signing-key lookup through
``DeploymentConfig.signing_key()`` -> ``ensure_signing_key``, which MINTS AND
PERSISTS ``.canaryprobe.key`` when absent. Two defects, both reproduced at the
shipped tag:

1. verify (an audit command) created a new root-of-trust key as a write side
   effect when the key file was lost.
2. On a read-only deployment dir, both ``verify`` and ``report`` crashed with a
   raw PermissionError traceback from the key-mint ``os.open`` (denial of
   evidence — the audit loop cannot complete).

These tests pin the fail-soft: verify never mints (guided exit 2 instead),
verify/report exit 2 (never raise) when the deployment dir is unwritable, and
``lookup_signing_key`` resolves env > file > None without writing.
"""

from __future__ import annotations

import os

import pytest
from typer.testing import CliRunner

from canaryprobe.cli import app
from canaryprobe.config import SIGNING_KEY_ENV, ensure_signing_key, lookup_signing_key

runner = CliRunner()

#: chmod-based tests are meaningless (and the chmod 0o500 is a no-op) for root.
_run_as_root = getattr(os, "geteuid", lambda: 1000)() == 0


def _deploy(tmp_path) -> None:
    result = runner.invoke(app, ["init", "--dir", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / ".canaryprobe.key").is_file()


# ---------------------------------------------------------------------------
# lookup_signing_key — the non-minting read path
# ---------------------------------------------------------------------------


def test_lookup_signing_key_env_beats_file(tmp_path, monkeypatch):
    ensure_signing_key(tmp_path)
    monkeypatch.setenv(SIGNING_KEY_ENV, "env-key")
    assert lookup_signing_key(tmp_path) == "env-key"


def test_lookup_signing_key_reads_existing_file(tmp_path, monkeypatch):
    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)
    key = ensure_signing_key(tmp_path)
    assert lookup_signing_key(tmp_path) == key


def test_lookup_signing_key_returns_none_when_absent(tmp_path, monkeypatch):
    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)
    assert lookup_signing_key(tmp_path) is None


def test_lookup_signing_key_never_writes(tmp_path, monkeypatch):
    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)
    assert lookup_signing_key(tmp_path) is None
    assert not (tmp_path / ".canaryprobe.key").exists()


# ---------------------------------------------------------------------------
# verify — guided exit, no mint, no crash
# ---------------------------------------------------------------------------


def test_verify_does_not_mint_signing_key(tmp_path):
    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    key_file.unlink()
    (tmp_path / "report.md").write_text("tampered body", encoding="utf-8")

    result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])

    assert result.exit_code == 2
    assert "signing key" in (result.output or "").lower()
    # The audit command must not create trust anchors as a side effect.
    assert not key_file.exists()


def test_verify_surfaces_error_instead_of_crash_on_readonly_dir(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o500 does not block root")
    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    key_file.unlink()
    (tmp_path / "report.md").write_text("body", encoding="utf-8")
    os.chmod(tmp_path, 0o500)
    try:
        result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    finally:
        os.chmod(tmp_path, 0o755)

    # Guided exit 2 — NOT the raw PermissionError traceback (which CliRunner
    # would report as exit code 1 + a stored PermissionError exception).
    assert result.exit_code == 2
    assert not isinstance(result.exception, PermissionError)


def test_verify_still_verifies_with_env_key(tmp_path, monkeypatch):
    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    monkeypatch.setenv(SIGNING_KEY_ENV, key_file.read_text(encoding="utf-8").strip())
    key_file.unlink()
    runner.invoke(app, ["report", "--dir", str(tmp_path)])

    result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])

    assert result.exit_code == 0
    assert "VERIFIED" in result.output


# ---------------------------------------------------------------------------
# report — guided exit instead of a raw traceback on an unwritable dir
# ---------------------------------------------------------------------------


def test_report_surfaces_error_instead_of_crash_on_readonly_dir(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o500 does not block root")
    _deploy(tmp_path)
    (tmp_path / ".canaryprobe.key").unlink()
    os.chmod(tmp_path, 0o500)
    try:
        result = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    finally:
        os.chmod(tmp_path, 0o755)

    assert result.exit_code == 2
    assert not isinstance(result.exception, PermissionError)


def test_report_surfaces_error_when_report_unwritable(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o500 does not block root")
    _deploy(tmp_path)  # key present — minting not needed
    os.chmod(tmp_path, 0o500)
    try:
        result = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    finally:
        os.chmod(tmp_path, 0o755)

    assert result.exit_code == 2
    assert not isinstance(result.exception, PermissionError)


# ---------------------------------------------------------------------------
# v0.12.0 — `report` must not mint a replacement trust anchor either
# ---------------------------------------------------------------------------


def test_report_does_not_mint_signing_key(tmp_path):
    """Regression for fix-report-mints-divergent-signing-key.

    ``verify`` was fixed in v0.10.0 to never mint, but ``report`` still reached
    ``config.signing_key()`` -> ``ensure_signing_key``. At v0.11.0 deleting
    ``.canaryprobe.key`` and running ``report`` minted a DIFFERENT key, exited 0,
    and made every already-issued report verify as TAMPERED — a silent rotation
    of the evidence chain's root of trust. Now report refuses (exit 2) and
    creates no key and no report.
    """
    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    key_file.unlink()

    result = runner.invoke(app, ["report", "--dir", str(tmp_path)])

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "signing key" in out.lower()
    assert not key_file.exists()
    assert not (tmp_path / "report.md").exists()


def test_report_uses_existing_key_not_a_fresh_one(tmp_path):
    """Guard: with the deployment key present, report signs with THAT key — the
    key file is byte-identical afterwards and the report verifies under it."""
    from canaryprobe.report import verify_report

    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    before = key_file.read_text(encoding="utf-8").strip()

    result = runner.invoke(app, ["report", "--dir", str(tmp_path)])

    assert result.exit_code == 0
    assert key_file.read_text(encoding="utf-8").strip() == before
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert verify_report(markdown, before) is True


# ---------------------------------------------------------------------------
# v0.13.0 — unreadable runtime files fold into guided fail-soft
# (fix-unreadable-runtime-files-guided)
# ---------------------------------------------------------------------------


def test_init_unreadable_signing_key_exits_guided_and_keeps_key(tmp_path):
    """Trigger (d): a chmod-000 existing .canaryprobe.key during init exits 2
    with a guided unreadable-key message, no traceback, and the key file left
    byte-identical (no replacement minted)."""
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    key_file = tmp_path / ".canaryprobe.key"
    config_file = tmp_path / "deployment.yaml"
    key_before = key_file.read_bytes()
    config_before = config_file.read_bytes()

    os.chmod(key_file, 0o000)
    try:
        result = runner.invoke(
            app, ["init", "--dir", str(tmp_path), "--hostnames", "2"]
        )
    finally:
        os.chmod(key_file, 0o600)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "signing key" in out.lower()
    assert "unreadable" in out.lower()
    assert "Traceback" not in out
    assert key_file.read_bytes() == key_before
    assert config_file.read_bytes() == config_before


def test_verify_unreadable_report_md_exits_guided_not_traceback(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    assert runner.invoke(app, ["report", "--dir", str(tmp_path)]).exit_code == 0
    report_md = tmp_path / "report.md"

    os.chmod(report_md, 0o000)
    try:
        result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    finally:
        os.chmod(report_md, 0o644)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "report unreadable" in out.lower()
    assert "Traceback" not in out


def test_verify_unreadable_signing_key_exits_guided_not_traceback(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    assert runner.invoke(app, ["report", "--dir", str(tmp_path)]).exit_code == 0
    key_file = tmp_path / ".canaryprobe.key"
    key_before = key_file.read_bytes()

    os.chmod(key_file, 0o000)
    try:
        result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    finally:
        os.chmod(key_file, 0o600)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "signing key" in out.lower()
    assert "unreadable" in out.lower()
    assert "Traceback" not in out
    assert key_file.read_bytes() == key_before


def test_verify_unreadable_manifest_exits_guided_corrupt_not_traceback(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    assert runner.invoke(app, ["report", "--dir", str(tmp_path)]).exit_code == 0
    manifest = tmp_path / "decoys.manifest.json"

    os.chmod(manifest, 0o000)
    try:
        result = runner.invoke(app, ["verify", "--dir", str(tmp_path)])
    finally:
        os.chmod(manifest, 0o644)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 1
    assert "CORRUPT" in out
    assert "Traceback" not in out


def test_report_unreadable_manifest_renders_corrupt_not_traceback(tmp_path):
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    manifest = tmp_path / "decoys.manifest.json"

    os.chmod(manifest, 0o000)
    try:
        result = runner.invoke(app, ["report", "--dir", str(tmp_path)])
    finally:
        os.chmod(manifest, 0o644)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 0
    assert "Traceback" not in out
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "manifest CORRUPT" in markdown
    assert "Evidence incomplete" in markdown


def test_watch_unreadable_decoys_json_exits_guided_not_traceback(tmp_path):
    """Trigger (c): a chmod-000 decoys.json makes watch exit 2 with the guided
    decoys.json corrupt re-init message, no traceback, sensors never arm."""
    if _run_as_root:
        pytest.skip("chmod 0o000 does not block root")
    _deploy(tmp_path)
    decoys_file = tmp_path / "decoys.json"

    os.chmod(decoys_file, 0o000)
    try:
        result = runner.invoke(
            app, ["watch", "--dir", str(tmp_path), "--duration", "0"]
        )
    finally:
        os.chmod(decoys_file, 0o644)

    out = (result.stdout or "") + (result.stderr or "")
    assert result.exit_code == 2
    assert "decoys.json corrupt" in out
    assert "re-init" in out.lower()
    assert "Traceback" not in out
    assert "ARMED" not in out
