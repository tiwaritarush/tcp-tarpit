"""No sockets or privileges. Pass a source directory to compare a previous checkout."""
import argparse
import hashlib
import json
import platform
import statistics
import sys
import threading
import time
import tracemalloc
from pathlib import Path
from types import ModuleType


def offline_only(*args, **kwargs):
    raise AssertionError("Network I/O is disabled in this benchmark")


def load_source(root):
    sys.path.insert(0, str(root))
    # Avoid even initializing a network adapter when importing the old handler.
    scapy = ModuleType("scapy.all")
    scapy.IP = scapy.TCP = scapy.send = offline_only
    sys.modules["scapy"] = ModuleType("scapy")
    sys.modules["scapy.all"] = scapy


def detector_pass(rows):
    from scanner_detector import ScannerDetector
    detector = ScannerDetector()
    decisions = bytearray()
    start = time.perf_counter()
    for key, port, when in rows:
        kind, count = detector.check(key, port, now=when)
        decisions.append(kind == "scanner")
    elapsed = time.perf_counter() - start
    return elapsed, hashlib.sha256(decisions).hexdigest(), len(detector.hits)


def timings(rows, repeats):
    detector_pass(rows[:500])
    runs = [detector_pass(rows) for _ in range(repeats)]
    times = [round(seconds * 1000, 3) for seconds, _, _ in runs]
    return dict(events=len(rows), times_ms=times, median_ms=statistics.median(times),
                decisions_sha256=runs[0][1], tracked=runs[0][2])


def memory_check():
    from scanner_detector import ScannerDetector
    detector = ScannerDetector()
    tracemalloc.start()
    for i in range(50000):
        detector.check("one-source", 80, now=i/10000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return dict(events=50000, history_entries=len(detector.hits["one-source"]),
                peak_python_bytes=peak)


def cleanup(cycles):
    from database import Database
    from scanner_detector import ScannerDetector
    from packet_handler import PacketHandler
    from config import MAX_STATES, MAX_DRIBBLES, STATE_TIMEOUT

    db = Database(":memory:")
    before = threading.active_count()
    legacy = not hasattr(PacketHandler, "tick")
    if legacy and cycles > 1:
        db.close()
        return None  # Do not accumulate leaked threads in the old version.
    if legacy:
        from dribble import DribbleManager
        pool = DribbleManager(offline_only, lambda cid: db.set_status(cid, "released"))
        handler = PacketHandler(db, ScannerDetector(), pool)
    else:
        now = 0
        handler = PacketHandler(db, ScannerDetector(), clock=lambda: now)

    times = []
    peak_active = 0
    stale = 0
    try:
        for cycle in range(cycles):
            now = cycle * (STATE_TIMEOUT + 2)
            for i in range(MAX_STATES):
                active = i < MAX_DRIBBLES
                cid = db.add_connection("fixture", 0, i, 0, 0, "fixture",
                                        "scanner" if active else "normal",
                                        "trapped" if active else "normal")
                state = dict(id=cid, last_seen=now, banner=b"demo", due=None,
                             classification="scanner" if active else "normal",
                             dribble_started=active if legacy else False)
                handler.states[i] = state
                if active:
                    if legacy:
                        pool.start(state)
                    else:
                        handler._schedule(state, now, 0)
            peak_active = max(peak_active, pool.active_count() if legacy else handler.active_count())
            now += STATE_TIMEOUT + 1
            start = time.perf_counter()
            if legacy:
                handler._prune_states(now)
            else:
                handler.tick()
            times.append((time.perf_counter() - start) * 1000)
            stale = db.connection.execute(
                "SELECT COUNT(*) FROM connections WHERE released_at IS NULL"
            ).fetchone()[0]
            if not legacy and (handler.states or handler.active_count() or stale):
                raise AssertionError(f"Cleanup incomplete after batch {cycle+1}")
        return dict(cycles=cycles, rows=db.get_stats()["total_connections"],
                    active_per_batch=peak_active, states_left=len(handler.states),
                    extra_threads_after_expiry=threading.active_count()-before,
                    pending_after_expiry=pool.active_count() if legacy else handler.active_count(),
                    open_rows=stale, median_batch_ms=round(statistics.median(times), 3),
                    p95_batch_ms=round(sorted(times)[(95*cycles-1)//100], 3))
    finally:
        if legacy:
            pool.stop_all()
        else:
            handler.shutdown()
        db.close()


def run(root):
    load_source(root)
    from config import TRAP_PORTS, MAX_TRACKED_IPS
    ports = list(TRAP_PORTS)
    mixed = [(str(i % 1024), ports[(i // 1024 + i) % len(ports)], i/1000)
             for i in range(50000)]
    churn = [(str(i), ports[0], i/1000) for i in range(2*MAX_TRACKED_IPS)]
    return dict(system=platform.system(), python=platform.python_version(),
                mixed=timings(mixed, 5), churn=timings(churn, 5),
                repeated=memory_check(), cleanup=cleanup(1), endurance=cleanup(100))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    options = parser.parse_args()
    print(json.dumps(run(options.source.resolve()), indent=2))
