import json
import stat

import pytest
from nexus_eval.inputs import load_runs

from lab.scenarios import beacon_sim, l3_many_ports
from lab.scenarios import tcp_scenario as writer


class FakeSocket:
    def __init__(self, outcome, missing_local=False):
        self.outcome = outcome
        self.missing_local = missing_local
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, seconds):
        assert 0 < seconds <= 1

    def bind(self, address):
        assert address == ("192.168.10.10", 0)

    def connect(self, address):
        self.address = address
        if self.outcome:
            raise self.outcome

    def getsockname(self):
        if self.missing_local:
            raise OSError("no local tuple")
        return "192.168.10.10", 53400

    def getpeername(self):
        return self.address


@pytest.mark.parametrize("module", [beacon_sim, l3_many_ports])
def test_cli_requires_isolated_lab_and_rejects_target_override(monkeypatch, module):
    monkeypatch.setattr(writer, "socket", lambda *a: pytest.fail("opened socket"))
    for args in ([], ["--isolated-lab", "--target", "203.0.113.1"]):
        with pytest.raises(SystemExit) as exc:
            module.main(args)
        assert exc.value.code == 2


@pytest.mark.parametrize(
    "module, scenario, count", [(beacon_sim, "L2", 3), (l3_many_ports, "L3", 30)]
)
def test_lab_writer_records_outcomes_and_os_identity(
    tmp_path, monkeypatch, module, scenario, count
):
    outlets = [
        FakeSocket(None),
        FakeSocket(ConnectionRefusedError()),
        FakeSocket(TimeoutError()),
    ]
    outlets.extend(FakeSocket(OSError()) for _ in range(count - 3))
    sockets = iter(outlets)
    monkeypatch.setattr(writer, "socket", lambda kind, protocol: next(sockets))
    monkeypatch.setattr(writer, "sleep", lambda _: None)
    monkeypatch.setattr(writer, "MAN_DIR", tmp_path)
    monkeypatch.setenv("NEXUS_TARGET", "203.0.113.1")
    monkeypatch.setenv("NEXUS_PORT_START", "1")
    monkeypatch.setattr(writer, "read_executable", lambda: "/usr/bin/python3.11")
    assert module.main(["--isolated-lab"]) == 0
    (path,) = tmp_path.glob(f"{scenario}-*.json")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    (run,) = load_runs([path])
    assert run.root is None
    (process,) = run.processes.values()
    assert process.binary == "/usr/bin/python3.11"
    assert process.invoked_binary is None
    assert len(run.manifest.attempts) == count
    assert [a.outcome for a in run.manifest.attempts[:3]] == [
        "established",
        "refused",
        "timeout",
    ]
    assert list(run.activity_owners) == [1]
    assert run.manifest.attempts[0].connection_step == 1
    assert all(a.connection_step is None for a in run.manifest.attempts[1:])
    expected = [9000] * 3 if scenario == "L2" else list(range(9100, 9130))
    assert [a.address for a in outlets] == [
        ("192.168.20.10", port) for port in expected
    ]
    assert all(a.closed for a in outlets)


def test_partial_capture_and_interruption_keep_unknowns(tmp_path, monkeypatch):
    first = FakeSocket(None, missing_local=True)
    interrupted = FakeSocket(KeyboardInterrupt())
    sockets = iter([first, interrupted])
    monkeypatch.setattr(writer, "socket", lambda *a: next(sockets))
    monkeypatch.setattr(writer, "sleep", lambda _: None)
    monkeypatch.setattr(writer, "MAN_DIR", tmp_path)
    monkeypatch.setattr(writer, "read_executable", lambda: None)
    assert beacon_sim.main(["--isolated-lab"]) == 130
    (file,) = tmp_path.glob("L2-*.json")
    document = json.loads(file.read_text())
    (run,) = load_runs([file])
    assert "binary" not in document["steps"][0]
    assert (
        "src_ip" not in document["steps"][1] and "src_port" not in document["steps"][1]
    )
    assert run.manifest.attempts[-1].outcome == "unknown"
    assert run.manifest.attempts[-1].connection_step is None
    assert first.closed and interrupted.closed


def test_failed_lab_source_bind_does_not_attempt_connection(tmp_path, monkeypatch):
    class WrongHost(FakeSocket):
        def bind(self, address):
            raise OSError("source IP unavailable")

        def connect(self, address):
            pytest.fail("connected without lab source address")

    outlet = WrongHost(None)
    monkeypatch.setattr(writer, "socket", lambda *a: outlet)
    monkeypatch.setattr(writer, "MAN_DIR", tmp_path)
    assert l3_many_ports.main(["--isolated-lab"]) == 1
    (run,) = load_runs(list(tmp_path.glob("*.json")))
    assert not run.manifest.attempts
    assert not run.activity_owners
    assert len(run.manifest.planned_targets) == 30
    assert outlet.closed
