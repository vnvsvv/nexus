"""main.py live agent: synthetic Tetragon records appended to a file, through the real agent, to the repo's mock server.

No Tetragon, VM or gateway is involved. Timestamps are taken from the clock when a record is written, so the agent's
real-time clock treats them as live.
"""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import main as linux_main
import pytest
from nexus_endpoint_core.agent import Agent
from tetragon_adapter import TetragonAdapter

from nexus_contracts import validate_against_schema

ROOT = Path(__file__).resolve().parents[2]
VM = "linux-vm-01"
SECRET = "SECRET-ARGUMENT-4711"
TOKEN = "devtoken"  # the mock server's token
HIDDEN = "Value-Not-Shown-0815"
SRC, DST = "192.168.10.10", "192.168.20.10"  # linux-vm-01, the lab receiver


# ---------------------------------------------------------------- synthetic Tetragon records
def stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


class Activity:
    """Tetragon JSON lines for one scenario. Start times are fixed when the process is created."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.lines: list[bytes] = []
        self.started: dict[str, tuple[int, str, str]] = {}

    def _write(self, record: dict) -> None:
        self.lines.append(json.dumps(record).encode() + b"\n")

    def exec(
        self,
        name: str,
        pid: int,
        binary: str,
        parent: str | None = None,
        arguments: str = "",
    ) -> None:
        start = stamp()
        self.started[name] = (pid, binary, start)
        process = {
            "exec_id": f"{self.tag}-{name}",
            "pid": pid,
            "binary": binary,
            "arguments": arguments,
            "uid": 0,
            "start_time": start,
            "flags": "execve clone",
        }
        parent_pid = self.started[parent][0] if parent else 1
        parent_id = f"{self.tag}-{parent}" if parent else f"{self.tag}-shell"
        process["parent_exec_id"] = parent_id
        self._write(
            {
                "time": start,
                "process_exec": {
                    "process": process,
                    "parent": {"exec_id": parent_id, "pid": parent_pid},
                },
            }
        )

    def _probe(self, name: str, function: str, args: list, **extra: object) -> None:
        pid, binary, start = self.started[name]
        process = {
            "exec_id": f"{self.tag}-{name}",
            "pid": pid,
            "binary": binary,
            "start_time": start,
        }
        self._write(
            {
                "time": stamp(),
                "process_kprobe": {
                    "function_name": function,
                    "process": process,
                    "args": args,
                    **extra,
                },
            }
        )

    def read(self, name: str, path: str) -> None:
        self._probe(
            name,
            "security_file_permission",
            [{"file_arg": {"path": path}}, {"int_arg": 4}],
            **{"return": {"int_arg": 0}},
        )

    def connect(self, name: str, dport: int, sport: int) -> None:
        sock = {
            "family": "AF_INET",
            "protocol": "IPPROTO_TCP",
            "saddr": SRC,
            "daddr": DST,
            "sport": sport,
            "dport": dport,
        }
        self._probe(name, "tcp_connect", [{"sock_arg": sock}])

    def data(self) -> bytes:
        return b"".join(self.lines)


def l1(tag: str = "l1") -> Activity:
    a = Activity(tag)
    a.exec("py", 5100, "/usr/bin/python3", arguments=f"stage.py --token {SECRET}")
    a.exec("sh", 5101, "/usr/bin/bash", parent="py")
    a.read("sh", "/lab/protected/canary.txt")
    a.connect("sh", 8080, 40100)
    return a


def l2(tag: str = "l2") -> Activity:
    a = Activity(tag)
    a.exec("bin", 5200, "/lab/bin/beacon-sim", arguments=f"--isolated-lab {SECRET}")
    for n in range(3):
        a.connect("bin", 9000, 40200 + n)
    return a


def l3(tag: str = "l3") -> Activity:
    a = Activity(tag)
    a.exec(
        "py", 5300, "/usr/bin/python3.11", arguments="l3_many_ports.py --isolated-lab"
    )
    for n in range(30):
        a.connect("py", 9001 + n, 40300 + n)
    return a


def append(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


# ---------------------------------------------------------------- mock server and agent driver
@pytest.fixture
def mock_server(monkeypatch):
    from starlette.testclient import TestClient

    spec = importlib.util.spec_from_file_location(
        "nexus_mock_server", ROOT / "tools" / "mock_server.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.STATE["incidents"].clear()
    module.posts = []

    class Counting(TestClient):
        def post(self, url, *args, **kwargs):
            module.posts.append(str(url))
            return super().post(url, *args, **kwargs)

    monkeypatch.setattr(
        "nexus_endpoint_core.agent.build_client",
        lambda config: Counting(module.app, base_url="http://testserver"),
    )
    return module


def incidents(server) -> list[dict]:
    return [entry["incident"] for entry in server.STATE["incidents"].values()]


def incident_posts(server) -> int:
    return sum(url.endswith("/incidents") for url in server.posts)


def rules(incident: dict) -> set[str]:
    return {m["rule_id"] for m in incident["rule_matches"]}


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    for name in [n for n in os.environ if n.startswith("NEXUS_")]:
        monkeypatch.delenv(name)
    monkeypatch.setattr(
        os, "environ", dict(os.environ)
    )  # read_env_file must not leak into other tests
    log = tmp_path / "tetragon.log"
    path = tmp_path / "agent.env"
    path.write_text(
        f"NEXUS_ENDPOINT_ID={VM}\nNEXUS_SERVER_URL=http://testserver/api/v1\nNEXUS_ALLOW_INSECURE_HTTP=1\n"
        f"NEXUS_ENDPOINT_TOKEN={TOKEN}\nNEXUS_STORE_PATH={tmp_path / 'agent.db'}\n"
        f"NEXUS_RULES_DIR={ROOT / 'contracts' / 'rules'}\nNEXUS_HOST_IPS={SRC}\nNEXUS_TETRAGON_LOG={log}\n",
        encoding="utf-8",
    )
    return path


def wait_for(predicate, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        time.sleep(0.05)


@pytest.fixture
def live(monkeypatch, env_file):
    """Run main() in this thread (it installs signal handlers); ``during(agent)`` runs in a helper thread once the
    start position is set, and the agent is stopped after it."""

    def run(during, *arguments: str) -> int:
        made: dict = {}
        ready = threading.Event()

        class Recording(Agent):
            def __init__(self, adapter, *args, **kwargs):
                super().__init__(adapter, *args, **kwargs)
                made["agent"], made["adapter"] = self, adapter

        class Signalling(TetragonAdapter):
            __module__ = (
                TetragonAdapter.__module__
            )  # main.py filters the adapter's logger by this name

            def __init__(self, *args, on_ready=None, **kwargs):
                def both():
                    on_ready()
                    ready.set()

                super().__init__(*args, on_ready=both, **kwargs)

        monkeypatch.setattr(linux_main, "Agent", Recording)
        monkeypatch.setattr(linux_main, "TetragonAdapter", Signalling)
        failure: list[BaseException] = []

        def drive() -> None:
            try:
                wait_for(lambda: "agent" in made)
                during(made["agent"], ready)
            except BaseException as exc:  # noqa: BLE001 - re-raised in the test thread
                failure.append(exc)
            finally:
                if "agent" in made:
                    made["agent"].stop()

        helper = threading.Thread(target=drive, daemon=True)
        helper.start()
        code = linux_main.main(["--env-file", str(env_file), *arguments])
        helper.join(30)
        if failure:
            raise failure[0]
        run.adapter = made.get("adapter")
        return code

    return run


def log_path(env_file: Path) -> Path:
    return env_file.parent / "tetragon.log"


def statuses(caplog) -> list[str]:
    found = []
    for record in caplog.records:
        try:
            found.append(json.loads(record.getMessage()).get("status"))
        except (ValueError, AttributeError):
            continue
    return [s for s in found if s]


# ---------------------------------------------------------------- tests
def test_old_content_is_not_read_and_the_same_activity_appended_gives_one_incident(
    mock_server, env_file, live
):
    log = log_path(env_file)
    activity = l2().data()
    log.write_bytes(activity)

    def during(agent, ready):
        assert ready.wait(10)
        time.sleep(
            2.5
        )  # a few loop turns: old content would have been published by now
        assert incidents(mock_server) == []
        append(log, activity)
        wait_for(lambda: incidents(mock_server))
        time.sleep(1.5)

    assert live(during) == 0
    (incident,) = incidents(mock_server)
    assert validate_against_schema("incident", incident) == []
    assert rules(incident) == {"NX-LIN-003"} and incident["endpoint_id"] == VM
    assert len(incident["connections"]) == 3
    assert live.adapter.losses() == {}


@pytest.mark.parametrize(
    ("make", "rule"), [(l1, "NX-LIN-001"), (l2, "NX-LIN-003"), (l3, "NX-LIN-002")]
)
def test_each_scenario_appended_live_reaches_the_mock_with_its_rule(
    mock_server, env_file, live, make, rule
):
    log = log_path(env_file)
    log.write_bytes(b"")

    def during(agent, ready):
        assert ready.wait(10)
        append(log, make().data())
        wait_for(lambda: any(rule in rules(i) for i in incidents(mock_server)))

    assert live(during) == 0
    matched = [i for i in incidents(mock_server) if rule in rules(i)]
    assert len(matched) == 1
    assert all(
        validate_against_schema("incident", i) == [] for i in incidents(mock_server)
    )


def test_a_restart_does_not_send_old_detections_again(mock_server, env_file, live):
    log = log_path(env_file)
    log.write_bytes(b"")

    def first(agent, ready):
        assert ready.wait(10)
        append(log, l2().data())
        wait_for(lambda: incidents(mock_server))
        wait_for(lambda: agent.stats().store.pending == 0)

    assert live(first) == 0
    sent, before = incident_posts(mock_server), list(mock_server.STATE["incidents"])
    assert sent >= 1

    def second(agent, ready):
        assert ready.wait(10)
        time.sleep(3)

    assert live(second) == 0
    assert (
        incident_posts(mock_server) == sent
        and list(mock_server.STATE["incidents"]) == before
    )


def test_a_process_started_before_the_agent_gets_no_invented_start(
    mock_server, env_file, live
):
    """L3's exec happened before the agent started; only its connections are read. NX-LIN-002 still fires, with the
    process as a placeholder: no start event and no parent link. Its start time is the one Tetragon reports in every
    connect record (observed by the sensor, not invented)."""
    log = log_path(env_file)
    activity = l3()
    start_line, connects = activity.lines[0], b"".join(activity.lines[1:])
    log.write_bytes(start_line)

    def during(agent, ready):
        assert ready.wait(10)
        append(log, connects)
        wait_for(lambda: incidents(mock_server))

    assert live(during) == 0
    (incident,) = incidents(mock_server)
    assert rules(incident) == {"NX-LIN-002"}
    (node,) = [
        n for n in incident["process_nodes"] if n["binary"].endswith("/python3.11")
    ]
    assert node["placeholder"] is True
    assert (
        node["start_time_utc"]
        == json.loads(start_line)["process_exec"]["process"]["start_time"][:23] + "Z"
    )
    assert node.get("parent_process_instance_id") is None
    assert not any(
        e["event"]["event_type"] == "process_start" for e in incident["evidence"]
    )
    assert {"PARENT_NOT_OBSERVED", "IDENTITY_INFERRED"} <= {
        g["code"] for g in incident["gaps"]
    }


def test_a_partial_last_line_at_start_is_skipped_and_counted(
    mock_server, env_file, live
):
    log = log_path(env_file)
    old = l2("old").data()
    log.write_bytes(old[:-40])  # the last record is cut in the middle

    def during(agent, ready):
        assert ready.wait(10)
        append(
            log, old[-40:] + l2().data()
        )  # the rest of the cut record, then a new activity
        wait_for(lambda: incidents(mock_server))
        time.sleep(1.5)

    assert live(during) == 0
    (incident,) = incidents(mock_server)
    assert all(
        not n["process_instance_id"].startswith(f"{VM}:old-")
        for n in incident["process_nodes"]
    )
    assert live.adapter.losses() == {"partial_line_at_start": 1}


def test_a_rotated_log_is_read_from_its_start(mock_server, env_file, live):
    log = log_path(env_file)
    log.write_bytes(l1("old").data())

    def during(agent, ready):
        assert ready.wait(10)
        log.rename(log.with_name("tetragon.log.1"))
        log.write_bytes(l2().data())
        wait_for(lambda: incidents(mock_server))
        time.sleep(1.5)

    assert live(during) == 0
    (incident,) = incidents(mock_server)
    assert rules(incident) == {"NX-LIN-003"}


def test_a_truncated_log_is_read_again_from_its_start(mock_server, env_file, live):
    log = log_path(env_file)
    log.write_bytes(l1("old").data())

    def during(agent, ready):
        assert ready.wait(10)
        time.sleep(0.6)  # at least one poll at the end of the old content
        log.write_bytes(
            l2().data() + b" " * 4096
        )  # copytruncate: new bytes from offset 0, longer than before
        wait_for(lambda: incidents(mock_server))
        time.sleep(1.5)

    assert live(during) == 0
    (incident,) = incidents(mock_server)
    assert rules(incident) == {"NX-LIN-003"}


def test_appending_to_a_log_read_from_its_end_is_not_mistaken_for_truncation(
    mock_server, env_file, live
):
    log = log_path(env_file)
    log.write_bytes(l1("old").data())

    def during(agent, ready):
        assert ready.wait(10)
        for _ in range(3):
            time.sleep(0.6)
            append(log, b"\n")  # blank lines: no event, but the byte checks run
        append(log, l2().data())
        wait_for(lambda: incidents(mock_server))
        time.sleep(1.5)

    assert live(during) == 0
    assert [rules(i) for i in incidents(mock_server)] == [{"NX-LIN-003"}]


def test_a_log_created_later_is_read_from_its_start_after_waiting_for_it(
    mock_server, env_file, live, caplog
):
    log = log_path(env_file)
    caplog.set_level("INFO")

    def during(agent, ready):
        time.sleep(1)
        assert not ready.is_set()
        log.write_bytes(l2().data())
        assert ready.wait(10)
        wait_for(lambda: incidents(mock_server))

    assert live(during) == 0
    assert [rules(i) for i in incidents(mock_server)] == [{"NX-LIN-003"}]
    assert statuses(caplog)[:3] == ["started", "waiting_for_log", "ready"]


def test_ready_is_logged_once_the_start_position_is_set(
    mock_server, env_file, live, caplog
):
    log_path(env_file).write_bytes(b"")
    caplog.set_level("INFO")

    def during(agent, ready):
        assert ready.wait(10)

    assert live(during) == 0
    assert statuses(caplog) == ["started", "ready", "stopped"]
    ready_line = next(
        json.loads(r.getMessage())
        for r in caplog.records
        if '"ready"' in r.getMessage()
    )
    assert ready_line == {"status": "ready", "mode": "live", "endpoint_id": VM}


def test_token_and_command_lines_never_reach_the_log(
    mock_server, env_file, live, caplog
):
    log = log_path(env_file)
    log.write_bytes(b"")
    caplog.set_level("DEBUG")
    bad = l2("bad")
    bad.connect(
        "bin", 9000, 0
    )  # rejected by the adapter: its diagnostic carries the raw record

    def during(agent, ready):
        assert ready.wait(10)
        append(log, b"not json\n" + bad.data() + l1().data())
        wait_for(lambda: len(incidents(mock_server)) == 2)
        time.sleep(1.5)

    assert live(during) == 0
    assert live.adapter.losses() == {"invalid_json": 1, "invalid_source_port": 1}
    text = caplog.text + "".join(
        json.dumps(r.__dict__, default=str) for r in caplog.records
    )
    for content in (TOKEN, SECRET, "/lab/protected/", DST, "beacon-sim", "raw_jsonl"):
        assert content not in text


def test_sigterm_stops_the_agent_cleanly_with_json_log_lines(tmp_path, env_file):
    """A separate process: the real signal handler and the script's log format. Nothing answers at the server URL, so
    delivery fails (counted); only loopback is involved."""
    log = log_path(env_file)
    log.write_bytes(b"")
    text = env_file.read_text(encoding="utf-8").replace(
        "http://testserver/api/v1", "http://127.0.0.1:9/api/v1"
    )
    env_file.write_text(text, encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": f"{ROOT}{os.pathsep}{ROOT / 'endpoint-linux'}",
    }
    process = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "endpoint-linux" / "main.py"),
            "--env-file",
            str(env_file),
        ],
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    lines: list[str] = []
    for line in process.stderr:
        lines.append(line)
        if '\\"ready\\"' in line:
            break
    append(log, l2().data())
    time.sleep(2)
    process.send_signal(signal.SIGTERM)
    _, rest = process.communicate(timeout=60)
    lines += rest.splitlines(keepends=True)
    assert process.returncode == 0
    parsed = [
        json.loads(line) for line in lines if line.strip()
    ]  # every line is one JSON object
    messages = [
        json.loads(p["message"]) for p in parsed if p["logger"] == "nexus.linux"
    ]
    assert [m.get("status") for m in messages] == ["started", "ready", "stopped"]
    assert messages[-1]["counters"]["events_processed"] == 4
    assert TOKEN not in "".join(lines) and SECRET not in "".join(lines)


@pytest.mark.parametrize(
    ("change", "setting"),
    [
        (
            ("NEXUS_ENDPOINT_TOKEN=" + TOKEN, "NEXUS_ENDPOINT_TOKEN=" + HIDDEN + " x"),
            "token",
        ),
        (
            (
                "NEXUS_SERVER_URL=http://testserver/api/v1",
                "NEXUS_SERVER_URL=http://testserver/" + HIDDEN,
            ),
            "NEXUS_SERVER_URL",
        ),
        (
            ("NEXUS_ENDPOINT_ID=" + VM, "NEXUS_ENDPOINT_ID=" + HIDDEN),
            "NEXUS_ENDPOINT_ID",
        ),
        (
            ("NEXUS_RULES_DIR=", "NEXUS_RULES_DIR=/nonexistent/" + HIDDEN + "#"),
            "NEXUS_RULES_DIR",
        ),
    ],
)
def test_configuration_errors_exit_2_and_name_the_setting_not_its_value(
    env_file, caplog, change, setting
):
    text = env_file.read_text(encoding="utf-8")
    assert change[0] in text
    env_file.write_text(text.replace(change[0], change[1], 1), encoding="utf-8")
    assert linux_main.main(["--env-file", str(env_file)]) == 2
    assert (
        setting in caplog.text
        and HIDDEN not in caplog.text
        and TOKEN not in caplog.text
    )


def test_env_file_refuses_unknown_lines_and_other_endpoint_id(
    env_file, tmp_path, caplog
):
    bad = tmp_path / "bad.env"
    bad.write_text(f"NEXUS_A=1\n{HIDDEN}\n", encoding="utf-8")
    assert linux_main.main(["--env-file", str(bad)]) == 2
    assert "line 2" in caplog.text and HIDDEN not in caplog.text
    caplog.clear()
    assert (
        linux_main.main(["--env-file", str(env_file), "--endpoint-id", "other-vm"]) == 2
    )
    assert "--endpoint-id differs from NEXUS_ENDPOINT_ID" in caplog.text


def test_an_unreadable_log_exits_1(env_file, caplog, tmp_path):
    os.environ["NEXUS_TETRAGON_LOG"] = str(
        tmp_path
    )  # a folder: exists but is no regular file
    assert linux_main.main(["--env-file", str(env_file)]) == 1
    assert "tetragon_export_unreadable" in caplog.text
    log = log_path(env_file)
    log.write_bytes(b"")
    log.chmod(0)
    os.environ["NEXUS_TETRAGON_LOG"] = str(log)
    if os.access(log, os.R_OK):
        pytest.skip("running as root: mode 000 is still readable")
    caplog.clear()
    assert linux_main.main(["--env-file", str(env_file)]) == 1
    assert "tetragon_export_unreadable" in caplog.text


def test_an_unusable_store_exits_1(env_file, caplog, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    os.environ["NEXUS_STORE_PATH"] = str(
        blocker / "agent.db"
    )  # its folder cannot be created
    log_path(env_file).write_bytes(b"")
    assert linux_main.main(["--env-file", str(env_file)]) == 1
    assert "store_unusable" in caplog.text


def test_replay_without_jsonl_out_is_refused(env_file, capsys):
    with pytest.raises(SystemExit) as exit_info:
        linux_main.main(["--env-file", str(env_file), "--replay"])
    assert exit_info.value.code == 2
    assert "--replay needs --jsonl-out" in capsys.readouterr().err


def test_adapter_default_still_reads_the_existing_log_from_its_start(tmp_path):
    log = tmp_path / "tetragon.log"
    log.write_bytes(l2().data())
    assert len(list(TetragonAdapter(log, follow=False).events())) == 4
    assert list(TetragonAdapter(log, follow=False, start_at_end=True).events()) == []
