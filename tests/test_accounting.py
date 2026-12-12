"""Offline invariants for detection, cleanup, dashboard and rule ownership."""
import random
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import scanner_detector as sd
from database import Database
from iptables import Iptables


def test_window_boundary():
    d = sd.ScannerDetector()
    d.check("a", 1, now=0)
    d.check("a", 2, now=2)
    assert d.check("a", 3, now=10) == ("scanner", 3)
    assert d.check("a", 3, now=10.001) == ("normal", 2)


def test_repeated_hits_retain_latest_time():
    d = sd.ScannerDetector()
    for n in range(10000):
        d.check("a", 1, now=n / 1000)
    assert len(d.hits["a"]) == 1
    assert d.check("a", 2, now=15) == ("normal", 2)


def test_recent_activity_survives_capacity_pressure(monkeypatch):
    monkeypatch.setattr(sd, "MAX_TRACKED_IPS", 2)
    d = sd.ScannerDetector()
    for i, key in enumerate(("a", "b", "a", "c")):
        d.check(key, 1, now=i)
    assert list(d.hits) == ["a", "c"]


def test_detector_matches_reference_on_50000_events():
    rng = random.Random(2026)
    d = sd.ScannerDetector()
    history = defaultdict(list)
    for i in range(50000):
        now = i / 100
        source = rng.randrange(256)
        port = rng.randrange(10)
        history[source].append((now, port))
        history[source] = [(t, p) for t, p in history[source] if now - t <= 10]
        n = len({p for _, p in history[source]})
        assert d.check(source, port, now) == ("scanner" if n >= 3 else "normal", n)


def test_parallel_updates_do_not_lose_source_history():
    detector = sd.ScannerDetector()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda i: detector.check("fixture", i % 10, 0), range(1000)))
    assert max(n for _, n in results) == 10
    assert len(detector.hits["fixture"]) == 10


def test_only_owned_rules_removed(monkeypatch):
    rules = Iptables()
    inserted, removed = [], []
    def fake_run(args, check=True):
        if args[0] == "-C":
            return SimpleNamespace(returncode=0 if args[1] == "INPUT" else 1)
        (inserted if args[0] == "-I" else removed).append(args[1:])
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(rules, "_run", fake_run)
    rules.install()
    rules.remove()
    rules.remove()
    assert inserted and removed == inserted[::-1]
    assert not rules.installed


def test_database_rolls_back_interrupted_insert():
    db = Database(":memory:")
    db.connection.execute("DROP TABLE stats")
    import sqlite3
    with pytest.raises(sqlite3.OperationalError):
        db.add_connection("test", 1, 2, 3, 4, "test", "normal", "normal")
    assert not db.get_recent_connections()
    db.close()


def test_dashboard_counts_only_current_work(monkeypatch):
    import web_dashboard
    monkeypatch.setattr(web_dashboard, "make_server", lambda *a, **kw: Mock())
    db = Database(":memory:")
    cid = db.add_connection("fixture", 0, 0, 0, 0, "fixture", "scanner", "trapped")
    db.set_status(cid, "expired")
    dash = web_dashboard.WebDashboard(db, SimpleNamespace(active_count=lambda: 0), "", 0)
    result = dash.app.test_client().get("/api/status").get_json()
    assert result["stats"]["total_connections"] == 1
    assert result["active_dribbles"] == 0
    assert result["connections"][0]["status"] == "expired"
    db.close()
