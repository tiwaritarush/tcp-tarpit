"""Local state and timer checks. No NFQUEUE, firewall changes or live sends."""
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import threading
import time

import pytest

import packet_handler as ph
from config import DRIBBLE_INTERVAL, NORMAL_CLOSE_DELAY, STATE_TIMEOUT, MAX_DRIBBLES
from database import Database
from scanner_detector import ScannerDetector


@pytest.mark.parametrize("name", ["normal_user", "scanner", "database", "safety"])
def test_original_script(name):
    path = Path(__file__).with_name(f"test_{name}.py")
    subprocess.run([sys.executable, "-B", str(path)], check=True, timeout=20)


@pytest.fixture
def lab(monkeypatch):
    state = SimpleNamespace(now=0.0, sent=[])
    state.db = Database(":memory:")
    state.handler = ph.PacketHandler(state.db, ScannerDetector(), clock=lambda: state.now)
    monkeypatch.setattr(state.handler, "_send", lambda *args: state.sent.append(args))
    yield state
    state.handler.shutdown()
    state.db.close()


def event(lab, index=0, flags=2, seq=12):
    ip = SimpleNamespace(src=f"fixture-{index}", dst="lab", ttl=64)
    tcp = SimpleNamespace(sport=10000 + index, dport=80, seq=seq, window=1024)
    key = lab.handler._key(ip, tcp)
    lab.handler._handle(key, ip, tcp, flags)
    return key


def schedule(lab, index=0, slow=True):
    key = event(lab, index)
    row = lab.handler.states[key]
    if slow:
        row["classification"] = "scanner"
    event(lab, index, flags=16)
    return key, row


def status(lab):
    return lab.db.get_recent_connections(1)[0]["status"]


def test_expiry_cancels_all_scheduled_work(lab):
    for i in range(MAX_DRIBBLES):
        schedule(lab, i)
    assert lab.handler.active_count() == MAX_DRIBBLES
    lab.now = STATE_TIMEOUT
    lab.handler.tick()
    assert not lab.handler.states and not lab.handler.active_count()
    assert len(lab.sent) == MAX_DRIBBLES
    rows = lab.db.get_recent_connections(MAX_DRIBBLES)
    assert len(rows) == MAX_DRIBBLES
    assert all(r["status"] == "expired" and r["released_at"] for r in rows)


def test_idle_expiry_without_another_packet(lab):
    schedule(lab)
    stop = threading.Event()
    timer = threading.Thread(target=lab.handler.run_timers, args=(stop,))
    timer.start()
    try:
        lab.now = STATE_TIMEOUT + 1
        end = time.monotonic() + 3
        while lab.handler.active_count() and time.monotonic() < end:
            time.sleep(0.01)
        assert status(lab) == "expired"
        assert not lab.handler.states
    finally:
        stop.set()
        timer.join(timeout=3)
    assert not timer.is_alive()


def test_delayed_close_releases_exactly_once(lab):
    schedule(lab, slow=False)
    lab.now = NORMAL_CLOSE_DELAY / 2
    lab.handler.tick()
    assert len(lab.sent) == 1
    lab.now = NORMAL_CLOSE_DELAY
    lab.handler.tick()
    lab.handler.tick()
    assert len(lab.sent) == 2
    assert status(lab) == "closed"
    assert not lab.handler.states


@pytest.mark.parametrize("slow", [True, False])
def test_early_release_cancels_output(lab, slow):
    schedule(lab, slow=slow)
    event(lab, flags=1)
    lab.now = DRIBBLE_INTERVAL + 1
    lab.handler.tick()
    assert len(lab.sent) == 1
    assert status(lab) == "released"


def test_duplicate_open_preserves_a_single_record(lab):
    k = event(lab)
    original = lab.handler.states[k]
    event(lab)
    assert lab.handler.states[k] is original
    assert lab.db.get_stats()["total_connections"] == 1


def test_replacement_is_safe_from_late_callbacks(lab):
    k, old = schedule(lab)
    event(lab, seq=555)
    lab.handler.release(k, old)
    assert lab.handler.states[k] is not old
    assert lab.db.get_recent_connections(2)[1]["status"] == "replaced"
    assert not lab.handler.active_count()


def test_shutdown_is_idempotent(lab):
    schedule(lab)
    schedule(lab, 1, slow=False)
    lab.handler.shutdown()
    lab.handler.shutdown()
    event(lab, 2)
    assert not lab.handler.states
    assert [r["status"] for r in lab.db.get_recent_connections()] == ["shutdown"] * 2


def test_timer_cap_and_no_catch_up_burst(lab):
    for i in range(MAX_DRIBBLES + 1):
        schedule(lab, i)
    assert lab.handler.active_count() == MAX_DRIBBLES
    lab.sent.clear()
    lab.now = DRIBBLE_INTERVAL * 2
    lab.handler.tick()
    lab.handler.tick()
    assert len(lab.sent) == MAX_DRIBBLES


def test_failed_output_is_final(lab, monkeypatch):
    schedule(lab)
    def fail(*args):
        raise OSError("simulated output failure")
    monkeypatch.setattr(lab.handler, "_send", fail)
    lab.now = DRIBBLE_INTERVAL
    lab.handler.tick()
    assert status(lab) == "error"
    assert not lab.handler.states


def test_release_during_inflight_close(lab, monkeypatch):
    key, row = schedule(lab, slow=False)
    monkeypatch.setattr(lab.handler, "_send", lambda *a: lab.handler.release(key, row))
    lab.now = NORMAL_CLOSE_DELAY
    lab.handler.tick()
    assert status(lab) == "released"


def test_final_status_not_overwritten(lab):
    key, row = schedule(lab)
    lab.handler.release(key, row)
    lab.db.set_status(row["id"], "expired")
    assert status(lab) == "released"


def test_offline_packet_to_sqlite_and_cleanup(lab):
    # Local serialization and parsing only. The fixture replaces the send function.
    from unittest.mock import Mock
    payload = bytes(ph.IP(src="192.0.2.4", dst="192.0.2.9") / ph.TCP(dport=80))
    queued = Mock()
    queued.get_payload.return_value = payload
    lab.handler.process_packet(queued)
    queued.drop.assert_called_once()
    assert lab.db.get_stats()["normal_connections"] == 1
    assert lab.db.get_recent_connections()[0]["source_ip"] == "192.0.2.4"
    lab.now = STATE_TIMEOUT + 1
    lab.handler.tick()
    assert status(lab) == "expired"
    assert not lab.handler.states
