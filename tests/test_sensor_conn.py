"""Tests for the TCP connect sensor (m2) and its v0.13.0 accept-resilience fixes.

Covers ``fix-conn-sensor-accept-resilience``:

* an ``accept()`` OSError keeps the accept loop running so a later connection is
  recorded as a ``TripEvent`` instead of silently completing into the kernel
  backlog (the old ``except OSError: break`` exited the thread while the
  listening socket stayed open);
* the EMFILE path recovers once file descriptors are released;
* ``watch`` fails loudly with exit 1 (and no success summary) when a sensor
  stops before the watch window ends.
"""

from __future__ import annotations

import errno
import socket
import threading
import time

from typer.testing import CliRunner

from canaryprobe.alarm import AuditLog, SensorKind
from canaryprobe.cli import app
from canaryprobe.config import DeploymentConfig, SensorBind
from canaryprobe.decoy import generate_decoys, write_decoys
from canaryprobe.sensor_conn import ConnSensor

runner = CliRunner()


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _cfg(tmp_path) -> DeploymentConfig:
    return DeploymentConfig(
        decoy_zone="corp.local",
        dns_sensor=SensorBind(host="127.0.0.1", port=_free_udp_port()),
        conn_sensor=SensorBind(host="127.0.0.1", port=_free_tcp_port()),
        base_dir=tmp_path,
    )


def _deploy(tmp_path) -> DeploymentConfig:
    cfg = _cfg(tmp_path)
    cfg.save()
    write_decoys(cfg, generate_decoys("corp.local", hostnames=1, credentials=0))
    return cfg


def _wait_for(pred, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False


class _FlakyAcceptSocket:
    """Proxy a real socket but raise an OSError from the next N accept() calls."""

    def __init__(self, real: socket.socket, failures: int, error: OSError | None = None):
        self._real = real
        self._remaining = failures
        self._error = error or OSError(errno.EMFILE, "Too many open files")

    def accept(self):
        if self._remaining > 0:
            self._remaining -= 1
            raise self._error
        return self._real.accept()

    def __getattr__(self, name):
        return getattr(self._real, name)


def _restore_socket(sensor: ConnSensor) -> None:
    if isinstance(sensor._sock, _FlakyAcceptSocket):
        sensor._sock = sensor._sock._real  # noqa: SLF001


# ---------------------------------------------------------------------------
# accept() OSError continuation
# ---------------------------------------------------------------------------


def test_conn_sensor_keeps_accepting_after_accept_oserror(tmp_path):
    """An accept() OSError must not kill the sensor: the next connection is
    still accepted and recorded as one TripEvent, and the sensor stays running."""
    cfg = _cfg(tmp_path)
    decoys = generate_decoys("corp.local", hostnames=1, credentials=0)
    events = []
    sensor = ConnSensor(cfg, decoys, events.append)
    sensor.start()
    try:
        sensor._sock = _FlakyAcceptSocket(sensor._sock, failures=1)  # noqa: SLF001
        time.sleep(0.3)  # let the first accept() raise and the loop recover
        assert sensor.is_running()

        with socket.create_connection(("127.0.0.1", cfg.conn_sensor.port), timeout=3):
            pass

        assert _wait_for(lambda: len(events) >= 1)
        assert sensor.is_running()
    finally:
        _restore_socket(sensor)
        sensor.stop()

    assert len(events) == 1
    assert events[0].sensor is SensorKind.CONN


def test_conn_sensor_recovers_from_repeated_emfile_accept_errors(tmp_path):
    """The EMFILE path: repeated accept() failures back off and the loop survives
    until descriptors are released, then records the next connection as a trip."""
    cfg = _cfg(tmp_path)
    decoys = generate_decoys("corp.local", hostnames=1, credentials=0)
    events = []
    sensor = ConnSensor(cfg, decoys, events.append)
    sensor.start()
    try:
        sensor._sock = _FlakyAcceptSocket(  # noqa: SLF001
            sensor._sock,
            failures=3,
            error=OSError(errno.EMFILE, "Too many open files"),
        )
        time.sleep(0.6)  # all three EMFILE failures and the backoffs elapse
        assert sensor.is_running()

        with socket.create_connection(("127.0.0.1", cfg.conn_sensor.port), timeout=3):
            pass

        assert _wait_for(lambda: len(events) >= 1)
        assert sensor.is_running()
    finally:
        _restore_socket(sensor)
        sensor.stop()

    assert len(events) == 1
    assert events[0].sensor is SensorKind.CONN


def test_conn_sensor_normal_connect_records_one_trip_control(tmp_path):
    """Control: with no accept error one connect records one trip and the
    sensor reports is_running() while serving."""
    cfg = _cfg(tmp_path)
    decoys = generate_decoys("corp.local", hostnames=1, credentials=0)
    events = []
    sensor = ConnSensor(cfg, decoys, events.append)
    sensor.start()
    try:
        assert sensor.is_running()
        with socket.create_connection(("127.0.0.1", cfg.conn_sensor.port), timeout=3):
            pass
        assert _wait_for(lambda: len(events) >= 1)
    finally:
        sensor.stop()

    assert len(events) == 1
    assert sensor.is_running() is False


# ---------------------------------------------------------------------------
# watch liveness
# ---------------------------------------------------------------------------


def _connect_once(port: int) -> None:
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)


def test_watch_exits_1_when_sensor_stops_unexpectedly(tmp_path, monkeypatch):
    """A sensor that dies before the watch deadline must produce a loud exit 1
    and omit the success summary (the old loop never checked is_running() and
    exited 0 with '0 trip event(s) recorded' → a CLEAN report)."""
    _deploy(tmp_path)
    # Make the TCP sensor thread exit immediately after start.
    monkeypatch.setattr(ConnSensor, "_serve", lambda self: None)

    result = runner.invoke(
        app, ["watch", "--dir", str(tmp_path), "--duration", "2"]
    )
    out = (result.stdout or "") + (result.stderr or "")

    assert result.exit_code == 1
    assert "sensor stopped unexpectedly" in out
    assert "TCP" in out
    assert "trip event(s) recorded" not in out


def test_watch_normal_connect_records_trip_and_exits_0(tmp_path):
    """Control: a normal connect during watch records one trip, prints the
    recorded summary and exits 0."""
    cfg = _deploy(tmp_path)
    worker = threading.Thread(
        target=_connect_once, args=(cfg.conn_sensor.port,), daemon=True
    )
    worker.start()

    result = runner.invoke(
        app, ["watch", "--dir", str(tmp_path), "--duration", "1"]
    )
    worker.join(timeout=2)
    out = (result.stdout or "") + (result.stderr or "")

    assert result.exit_code == 0
    assert "1 trip event(s) recorded" in out
    events = AuditLog(cfg.audit_path).read()
    assert len(events) == 1
    assert events[0].sensor is SensorKind.CONN


def test_watch_timed_stop_without_errors_exits_0(tmp_path):
    """Control: a timed stop with no trips or errors still exits 0."""
    _deploy(tmp_path)

    result = runner.invoke(
        app, ["watch", "--dir", str(tmp_path), "--duration", "0.2"]
    )
    out = (result.stdout or "") + (result.stderr or "")

    assert result.exit_code == 0
    assert "Sensors stopped. 0 trip event(s) recorded" in out
