"""main.py: synthetic W1 records through the real agent to the repo's mock server. No Sysmon, VM or gateway involved."""

from __future__ import annotations

import importlib.util
import json
import logging

import pytest
from conftest import ROOT
from nexus_contracts import validate_against_schema
from nexus_endpoint_core.config import ConfigError

import main as windows_main
import windows_adapter
from windows_adapter import SysmonAdapter, xml_files

SAMPLES = ROOT / "endpoint-windows" / "tests" / "samples"
VM = "windows-vm-01"


@pytest.fixture
def mock_server(monkeypatch):
    from starlette.testclient import TestClient

    spec = importlib.util.spec_from_file_location("nexus_mock_server", ROOT / "tools" / "mock_server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.STATE["incidents"].clear()
    monkeypatch.setattr(
        "nexus_endpoint_core.agent.build_client", lambda config: TestClient(module.app, base_url="http://testserver")
    )
    return module


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    import os

    for name in [n for n in os.environ if n.startswith("NEXUS_")]:
        monkeypatch.delenv(name)
    monkeypatch.setattr(os, "environ", dict(os.environ))  # read_env_file must not leak into other tests
    path = tmp_path / "agent.env"
    path.write_text(
        "# comment\n\n"
        f"NEXUS_ENDPOINT_ID={VM}\nNEXUS_SERVER_URL=http://testserver/api/v1\nNEXUS_ALLOW_INSECURE_HTTP=1\n"
        f"NEXUS_ENDPOINT_TOKEN=devtoken\nNEXUS_STORE_PATH={tmp_path / 'agent.db'}\n"
        f"NEXUS_RULES_DIR={ROOT / 'contracts' / 'rules'}\nNEXUS_HOST_IPS=192.168.20.10\n",
        encoding="utf-8",
    )
    return path


def test_w1_replay_delivers_the_complete_incident_and_stops(mock_server, env_file):
    assert windows_main.main(["--replay-xml", str(SAMPLES), "--env-file", str(env_file)]) == 0
    (entry,) = mock_server.STATE["incidents"].values()
    incident = entry["incident"]
    assert validate_against_schema("incident", incident) == []
    assert (incident["endpoint_id"], incident["os"], incident["severity"]) == (VM, "windows", "high")
    assert incident["status"] == "closed"
    assert {m["rule_id"] for m in incident["rule_matches"]} == {"NX-WIN-001"}
    assert set(incident["technique_ids"]) == {"T1059.001", "T1074.001", "T1105"}

    names = {p["process_instance_id"]: p["binary"].rsplit("\\", 1)[-1] for p in incident["process_nodes"]}
    assert names[incident["root_process_instance_id"]] == "cmd.exe" and "powershell.exe" in names.values()
    edges = {(r["type"], names.get(r["from"]), r["basis"]) for r in incident["relationships"]}
    assert {("PARENT_OF", "cmd.exe", "observed"), ("ACCESSED_FILE", "powershell.exe", "observed"),
            ("CONNECTED_TO", "powershell.exe", "observed")} <= edges  # fmt: skip
    (connection,) = incident["connections"]
    assert [connection[k] for k in ("src_ip", "src_port", "dst_ip", "dst_port", "direction")] == [
        "192.168.20.10", 49812, "192.168.10.10", 8080, "outbound"]  # fmt: skip
    gaps = {g["code"] for g in incident["gaps"]}
    assert {"FILE_READ_NOT_OBSERVABLE_ON_WINDOWS", "PARENT_NOT_OBSERVED"} <= gaps
    assert all(item["event"]["attributes"]["replayed"] is True for item in incident["evidence"])


def test_early_network_and_dns_timestamps_still_give_one_incident(mock_server, env_file, tmp_path):
    """Sysmon can stamp events 3 and 22 too early, even before the start of their own process, and writes a failed
    lookup as "-". The values here are synthetic."""
    folder = tmp_path / "xml"
    folder.mkdir()
    changes = {
        "eid3": ("2026-11-20 10:00:14.410", "2026-11-20 10:00:13.600"),
        "eid22": ("2026-11-20 10:00:14.250", "2026-11-20 10:00:09.700"),  # powershell.exe starts at 10.081
    }
    for path in SAMPLES.glob("*.xml"):
        text = path.read_text(encoding="utf-8")
        eid = path.stem.rsplit("-", 1)[-1]
        if eid in changes:
            assert changes[eid][0] in text
            text = text.replace(*changes[eid])
        if eid == "eid22":
            answers = "type:  5 linux-vm-01.nexus.test;::ffff:192.168.10.10;"
            assert answers in text
            text = text.replace(answers, "-")
        (folder / path.name).write_text(text, encoding="utf-8")

    events = {e.event_type: e for e in SysmonAdapter(xml_files(folder)).events()}
    assert events["dns_query"].timestamp_utc == "2026-11-20T10:00:09.700Z"  # kept as written, not corrected
    assert events["dns_query"].dns.answers == []

    assert windows_main.main(["--replay-xml", str(folder), "--env-file", str(env_file)]) == 0
    (entry,) = mock_server.STATE["incidents"].values()
    incident = entry["incident"]
    assert incident["status"] == "closed" and {m["rule_id"] for m in incident["rule_matches"]} == {"NX-WIN-001"}
    (connection,) = incident["connections"]
    assert connection["first_seen_utc"] == "2026-11-20T10:00:13.600Z"


def test_a_process_whose_start_was_filtered_is_a_placeholder_with_its_gap(mock_server, env_file, tmp_path):
    """As on the laptop profile: cmd.exe has no event 1."""
    folder = tmp_path / "xml"
    folder.mkdir()
    for path in sorted(SAMPLES.glob("*.xml"))[1:]:
        (folder / path.name).write_bytes(path.read_bytes())
    assert windows_main.main(["--replay-xml", str(folder), "--env-file", str(env_file)]) == 0
    (entry,) = mock_server.STATE["incidents"].values()
    assert "PARENT_NOT_OBSERVED" in {g["code"] for g in entry["incident"]["gaps"]}
    root = entry["incident"]["root_process_instance_id"]
    assert root.endswith("000000000003}")  # powershell: the climb stops before a parent nobody observed


def test_jsonl_needs_no_server_and_leaves_command_lines_out(env_file, tmp_path):
    out = tmp_path / "events.jsonl"
    arguments = ["--replay-xml", str(SAMPLES), "--jsonl-out", str(out)]
    assert windows_main.main(arguments) == 0
    events = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 8 and not any("command_line" in e for e in events)
    assert all(validate_against_schema("host_event", e) == [] for e in events)
    assert windows_main.main(arguments) == 1  # never overwrites
    kept = tmp_path / "kept.jsonl"
    assert windows_main.main([*arguments[:-1], str(kept), "--include-command-line"]) == 0
    assert "Bypass" in kept.read_text(encoding="utf-8")


def test_configuration_errors_name_the_setting_and_not_its_value(env_file, caplog):
    env_file.write_text(env_file.read_text(encoding="utf-8").replace("=devtoken", "=SECRET token"), encoding="utf-8")
    assert windows_main.main(["--replay-xml", str(SAMPLES), "--env-file", str(env_file)]) == 2
    assert "token" in caplog.text and "SECRET" not in caplog.text


def test_env_file_refuses_unknown_lines_and_never_overrides(env_file, tmp_path, monkeypatch):
    import os

    os.environ["NEXUS_ENDPOINT_ID"] = "already-set"
    windows_main.read_env_file(env_file)
    assert os.environ["NEXUS_ENDPOINT_ID"] == "already-set" and os.environ["NEXUS_HOST_IPS"] == "192.168.20.10"
    bad = tmp_path / "bad.env"
    bad.write_text("NEXUS_A=1\nSECRET\n", encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        windows_main.read_env_file(bad)
    assert "line 2" in str(caught.value) and "SECRET" not in str(caught.value)


def test_private_diagnostics_lets_only_known_fields_through(caplog):
    log = logging.getLogger(windows_adapter.__name__)
    private = windows_main.PrivateDiagnostics()
    log.addFilter(private)
    try:
        with caplog.at_level(logging.WARNING):
            log.warning(json.dumps({"sensor": "sysmon", "reason": "x", "command_line": "SECRET"}))
            log.warning("SECRET in plain text")
            list(SysmonAdapter(["<broken"]).events())
    finally:
        log.removeFilter(private)
    assert "SECRET" not in caplog.text
    reasons = [json.loads(r.getMessage())["reason"] for r in caplog.records]
    assert reasons == ["x", "unstructured_diagnostic", "invalid_xml"]


def test_log_lines_are_json_and_name_an_exception_by_type_only():
    try:
        raise ValueError("SECRET")
    except ValueError:
        import sys

        record = logging.LogRecord("n", logging.ERROR, "f", 1, "failed %d", (1,), sys.exc_info())
    line = json.loads(windows_main.JsonLines().format(record))
    assert (line["message"], line["exception"]) == ("failed 1", "ValueError") and "SECRET" not in json.dumps(line)


def test_xml_files_accepts_a_powershell_export_with_bom(tmp_path):
    text = next(xml_files(sorted(SAMPLES.glob("*.xml"))[0]))
    (tmp_path / "raw-001-eid1.xml").write_text(text, encoding="utf-8-sig")
    assert [e.event_type for e in SysmonAdapter(xml_files(tmp_path)).events()] == ["process_start"]
