"""No root access, live sockets, process signals or firewall changes."""
import sys
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from database import Database


@pytest.fixture
def runtime(monkeypatch):
    monkeypatch.setitem(sys.modules, "netfilterqueue", SimpleNamespace(NetfilterQueue=Mock))
    import main
    monkeypatch.setattr(main, "set_up_logging", lambda *a: None)
    monkeypatch.setattr(main.signal, "signal", lambda *a: None)
    return main


def test_instance_lock_is_exclusive(runtime, tmp_path):
    pytest.importorskip("fcntl")
    path = tmp_path / "test.pid"
    with runtime.instance_lock(path):
        assert path.read_text().split()[0] == str(runtime.os.getpid())
        with pytest.raises(SystemExit):
            with runtime.instance_lock(path):
                pytest.fail("a second process must not acquire the lock")
    assert not path.read_bytes()


def test_restart_finalizes_only_interrupted_records(tmp_path):
    path = tmp_path / "replay.db"
    db = Database(path)
    for i in range(2):
        db.add_connection("fixture", 0, i, 0, 0, "test", "normal", "normal")
    db.set_status(1, "closed")
    db.close()
    db = Database(path)
    db.recover_interrupted()
    rows = db.get_recent_connections()
    assert [row["status"] for row in rows] == ["interrupted", "closed"]
    assert all(row["released_at"] for row in rows)
    db.close()


@pytest.mark.parametrize("failure", [True, False])
def test_runtime_cleanup(runtime, monkeypatch, tmp_path, failure):
    queue, rules = Mock(), Mock()
    monkeypatch.setattr(runtime, "NetfilterQueue", lambda: queue)
    monkeypatch.setattr(runtime, "Iptables", lambda *_: rules)
    args = SimpleNamespace(data_dir=tmp_path, queue=1, no_web=True, no_dashboard=True)
    if failure:
        rules.install.side_effect = RuntimeError("simulated setup failure")
        with pytest.raises(RuntimeError):
            runtime.serve(args)
    else:
        runtime.serve(args)
        queue.run.assert_called_once()
    rules.remove.assert_called_once()
    queue.unbind.assert_called_once()
    assert not any(t.name == "connection-timers" for t in threading.enumerate())
