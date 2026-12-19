"""Pure helpers of the host agent (no network, no inotify)."""
import importlib.util
import pathlib
import tempfile

import pytest

_path = pathlib.Path(__file__).resolve().parents[2] / "agent" / "miragenet_agent.py"
_spec = importlib.util.spec_from_file_location("miragenet_agent", _path)
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)


def test_path_traversal_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        assert agent.safe_target(root, "finance/q3.xlsx").parent.name == "finance"
        for bad in ["../evil", "a/../../evil", "/etc/passwd"]:
            with pytest.raises(ValueError):
                agent.safe_target(root, bad)


def test_auth_line_parsing():
    assert agent.parse_auth_line("sshd[1]: Failed password for invalid user svc_bkp from 203.0.113.9 port 22 ssh2") == ("svc_bkp", "203.0.113.9", False)
    assert agent.parse_auth_line("sshd[1]: Accepted publickey for svc_bkp from 2001:db8::5 port 5") == ("svc_bkp", "2001:db8::5", True)
    assert agent.parse_auth_line("sshd[1]: Invalid user admin from 198.51.100.2 port 1") == ("admin", "198.51.100.2", False)
    assert agent.parse_auth_line("CRON[3]: session opened") is None


def test_debouncer_collapses_bursts():
    clock = [0.0]
    d = agent.Debouncer(2.0, clock=lambda: clock[0])
    assert d.should_emit(("a", "read")) and not d.should_emit(("a", "read"))
    assert d.should_emit(("b", "read"))
    clock[0] = 3.0
    assert d.should_emit(("a", "read"))


def test_plant_writes_files_and_removes_retired_decoys():
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        item = lambda i, body: {"id": i, "relpath": f"finance/{i}.txt", "content": body, "sha256": agent.sha256(body)}
        first = agent.plant(root, {"files": [item("d1", "one"), item("d2", "two")]})
        assert set(first) == {"finance/d1.txt", "finance/d2.txt"} and (root / "finance/d1.txt").read_text() == "one"
        second = agent.plant(root, {"files": [item("d2", "two"), item("d3", "three")]})
        assert not (root / "finance/d1.txt").exists() and (root / "finance/d3.txt").exists()
        assert set(second) == {"finance/d2.txt", "finance/d3.txt"}
        with pytest.raises(ValueError):
            agent.plant(root, {"files": [{"id": "x", "relpath": "../x", "content": "", "sha256": agent.sha256("")}]})


def test_polling_watcher_detects_modify_and_delete():
    import os, time
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        agent.plant(root, {"files": [{"id": "d", "relpath": "a.txt", "content": "x", "sha256": agent.sha256("x")}]})
        watcher = agent.PollingWatcher(root, {"a.txt": {"id": "d"}})
        assert watcher.poll() == []
        target = root / "a.txt"
        st = target.stat()
        os.utime(target, (st.st_atime, st.st_mtime + 5))
        assert watcher.poll() == [("a.txt", "modify")]
        target.unlink()
        assert watcher.poll() == [("a.txt", "delete")]
