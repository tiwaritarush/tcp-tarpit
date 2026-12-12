"""Offline replay through the handler and an actual temporary SQLite file."""
import json
import math
import statistics
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from measure import load_source

load_source(Path(__file__).resolve().parents[1])
from config import NORMAL_CLOSE_DELAY, STATE_TIMEOUT, TRAP_PORTS
from database import Database
from packet_handler import PacketHandler
from scanner_detector import ScannerDetector


def replay(path):
    db = Database(path)
    now = 0.0
    handler = PacketHandler(db, ScannerDetector(), clock=lambda: now)
    handler._send = lambda *args: None  # local simulation only
    latencies = []
    ports = list(TRAP_PORTS)
    started = time.perf_counter()
    try:
        for batch in range(20):
            for i in range(32):
                ip = SimpleNamespace(src=f"fixture-{batch}-{i}", dst="lab", ttl=64)
                for j in range(3):
                    tcp = SimpleNamespace(sport=1000+j, dport=ports[(i+j) % len(ports)],
                                          window=1024, seq=0)
                    key = handler._key(ip, tcp)
                    start = time.perf_counter()
                    handler._handle(key, ip, tcp, 2)
                    handler._handle(key, ip, tcp, 16)
                    latencies.append((time.perf_counter() - start) * 1000)
            now += NORMAL_CLOSE_DELAY + 0.01
            handler.tick()
            assert handler.active_count() == 32
            now += STATE_TIMEOUT + 1
            handler.tick()
            assert not handler.states and handler.active_count() == 0
        elapsed = time.perf_counter() - started
        outcomes = dict(db.connection.execute("SELECT status, COUNT(*) FROM connections GROUP BY status"))
        assert outcomes == {"expired": 640, "closed": 1280}
        assert db.get_stats()["total_connections"] == len(latencies)
        assert db.connection.execute(
            "SELECT COUNT(*) FROM connections WHERE released_at IS NULL"
        ).fetchone()[0] == 0
        return dict(connections=len(latencies), outcomes=outcomes, elapsed_s=round(elapsed, 3),
                    median_ms=round(statistics.median(latencies), 3),
                    p95_ms=round(sorted(latencies)[math.ceil(.95 * len(latencies))-1], 3))
    finally:
        handler.shutdown()
        db.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        results = [replay(Path(tmp) / f"pass-{i}.db") for i in range(5)]
        print(json.dumps(results, indent=2))
