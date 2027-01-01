"""Sysmon XML -> HostEvent. The samples are SYNTHETIC: nothing here shows what a real Sysmon writes."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest
from nexus_contracts import validate_against_schema

import windows_event_log
from windows_adapter import SysmonAdapter, xml_files

SAMPLES = Path(__file__).parent / "samples"
VM = "windows-vm-01"
CMD, PS = (f"{VM}:{{5eed0000-0000-0000-0000-{n:012x}}}" for n in (2, 3))
PS_EXE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
ZERO = "{00000000-0000-0000-0000-000000000000}"


def sample(eid: int, index: int = 0) -> str:
    return sorted(SAMPLES.glob(f"synthetic-*-eid{eid}.xml"))[index].read_text(encoding="utf-8")


def swap(text: str, *pairs: tuple[str, str]) -> str:
    for old, new in pairs:
        assert old in text, old
        text = text.replace(old, new)
    return text


def run(*records: str, **options) -> tuple[list, SysmonAdapter]:
    adapter = SysmonAdapter(records, **options)
    return list(adapter.events()), adapter


def one(text: str):
    (event,), adapter = run(text)
    assert adapter.losses() == {}
    return event


def test_every_sample_becomes_a_schema_valid_event():
    events, adapter = run(*xml_files(SAMPLES))
    assert [e.event_type for e in events] == [
        "process_start", "process_start", "file_access", "dns_query",
        "process_exit", "process_exit", "network_connect", "file_access",
    ]  # fmt: skip
    for event in events:
        assert validate_against_schema("host_event", event.model_dump(mode="json", exclude_none=True)) == []
        assert (event.os, event.endpoint_id, event.user) == ("windows", VM, f"{VM}\\labuser")
        assert event.attributes["sensor"] == "sysmon" and event.attributes["identity_resolution"] == "native"
    assert len({e.event_id for e in events}) == len(events)
    assert adapter.losses() == {} and adapter.finished and adapter.emitted == 8


def test_event_1_is_a_process_start_with_its_parent():
    event = one(sample(1, 1))
    assert (event.process_instance_id, event.parent_process_instance_id) == (PS, CMD)
    assert (event.pid, event.ppid, event.binary) == (5133, 5120, PS_EXE)
    assert event.command_line == "powershell -ExecutionPolicy Bypass -File C:\\Lab\\scenarios\\w1_stage.ps1"
    assert event.sha256 == "b" * 64
    assert event.timestamp_utc == event.process_start_time_utc == "2026-11-20T10:00:10.081Z"
    assert event.attributes == {"sensor": "sysmon", "sensor_event_id": 1, "raw_ref": "sysmon:102",
                                "identity_resolution": "native"}  # fmt: skip


def test_event_3_keeps_the_tuple_and_names_no_parent():
    event = one(sample(3))
    assert event.network.model_dump() == {
        "protocol": "TCP", "src_ip": "192.168.20.10", "src_port": 49812, "dst_ip": "192.168.10.10", "dst_port": 8080,
        "direction": "outbound",
    }  # fmt: skip
    assert event.attributes["initiated"] is True
    assert event.parent_process_instance_id is None and event.ppid is None


def test_an_accepted_connection_is_inbound_and_the_addresses_stay_as_sysmon_wrote_them():
    event = one(swap(sample(3), ("'Initiated'>true", "'Initiated'>false")))
    assert (event.network.direction, event.network.src_ip, event.network.dst_ip) == (
        "inbound", "192.168.20.10", "192.168.10.10")  # fmt: skip
    assert event.attributes["initiated"] is False


@pytest.mark.parametrize(
    "written, expected",
    [("0:0:0:0:0:0:0:1", "::1"), ("::ffff:192.168.10.10", "192.168.10.10"), ("FE80:0:0:0:0:0:0:1", "fe80::1")],
)
def test_addresses_get_one_spelling(written, expected):
    assert one(swap(sample(3), ("192.168.10.10", written))).network.dst_ip == expected


def test_files_dns_and_exit():
    created, deleted = one(sample(11)), one(sample(26))
    assert (created.file.path, created.file.operation) == ("C:\\Lab\\staging\\report.zip", "create")
    assert deleted.file.operation == "delete" and deleted.sha256 is None  # the hash is the file's, not the process's
    assert one(swap(sample(26), ("<EventID>26<", "<EventID>23<"))).file.operation == "delete"
    query = one(sample(22))
    assert (query.dns.query, query.dns.answers) == ("receiver.nexus.test", ["192.168.10.10"])
    assert one(sample(5)).process_instance_id == PS


def test_unknown_event_ids_and_other_providers_are_ignored_not_counted_as_lost():
    other = swap(sample(5), ("Name='Microsoft-Windows-Sysmon'", "Name='Other'"))
    events, adapter = run(swap(sample(5), ("<EventID>5<", "<EventID>16<")), other)
    assert events == [] and adapter.losses() == {}


@pytest.mark.parametrize(
    "eid, change",
    [
        (1, ("{5eed0000-0000-0000-0000-000000000002}", ZERO)),
        (1, ("2026-11-20 10:00:10.000", "20/11/2026 10:00")),
        (1, ("2026-11-20 10:00:10.000", "2026-13-40 10:00:10.000")),
        (5, ("{5eed0000-0000-0000-0000-000000000003}", "not-a-guid")),
        (5, (PS_EXE, "")),
        (3, (">tcp<", ">icmp<")),
        (3, (">8080<", ">80800<")),
        (3, ("192.168.10.10", "linux-vm-01")),
        (3, (">true<", "><")),
        (11, ("C:\\Lab\\staging\\report.zip", "")),
        (22, ("receiver.nexus.test", "")),
    ],
)
def test_unusable_records_are_counted_and_the_stream_goes_on(eid, change):
    events, adapter = run(swap(sample(eid), change), sample(11), replayed=True)
    assert [e.event_type for e in events] == ["file_access"]
    assert adapter.losses() == {"records_rejected": 1}


@pytest.mark.parametrize("text", ["", "<Event>", "<!DOCTYPE x><Event/>", "x" * (1024 * 1024 + 1)])
def test_text_that_is_not_an_event_is_rejected(text):
    events, adapter = run(text)
    assert events == [] and adapter.losses() == {"records_rejected": 1}


@pytest.mark.parametrize("dirt", ["\x01", "&#x1;", "&#8;", "\ud800"])
def test_a_control_character_cannot_hide_an_event(dirt):
    event = one(swap(sample(1, 1), ("w1_stage.ps1</Data><Data Name='CurrentDirectory'",
                                    f"w1_stage.ps1{dirt}</Data><Data Name='CurrentDirectory'")))  # fmt: skip
    assert event.command_line.endswith("w1_stage.ps1\ufffd")
    assert event.attributes["invalid_characters_replaced"] is True


def test_missing_optional_fields_stay_missing():
    text = sample(1, 0)
    for field in ("ParentProcessId", "CommandLine", "Hashes", "User"):
        text = text.replace(f"Name='{field}'", "Name='SomethingNew'")
    event = one(swap(text, ("{5eed0000-0000-0000-0000-000000000001}", ZERO)))
    assert (event.ppid, event.command_line, event.sha256, event.user) == (None, None, None, None)
    assert event.parent_process_instance_id is None
    assert event.attributes["parent_unresolved"] == "sysmon_parent_guid_missing"


# ------------------------------------------------------------------ events without a ProcessGuid
def without_guid(text: str) -> str:
    return swap(text, ("{5eed0000-0000-0000-0000-000000000003}", ZERO))


def test_a_connection_without_a_guid_is_attributed_by_pid_and_says_so():
    events, _ = run(sample(1, 1), without_guid(sample(3)))
    assert events[1].process_instance_id == PS
    assert events[1].attributes["identity_resolution"] == "pid_start_time"


@pytest.mark.parametrize(
    "before, change",
    [
        ([], None),  # the PID was never seen
        ([sample(1, 1), sample(5)], None),  # the process that had it is gone
        ([sample(1, 1)], (PS_EXE, "C:\\Lab\\bin\\other.exe")),  # another program has the PID now
        ([sample(1, 1)], ("2026-11-20 10:00:14.410", "2026-11-20 10:00:09.000")),  # before that process started
    ],
)
def test_it_is_not_attributed_when_the_pid_proves_nothing(before, change):
    text = without_guid(sample(3))
    events, adapter = run(*before, swap(text, change) if change else text, replayed=True)
    assert len(events) == len(before) and adapter.losses() == {"records_rejected": 1}


# ------------------------------------------------------------------ losses and privacy
def numbered(number: int, eid: int = 5) -> str:
    return swap(sample(5), ("<EventRecordID>105<", f"<EventRecordID>{number}<"), ("<EventID>5<", f"<EventID>{eid}<"))


def test_skipped_record_numbers_are_counted_exactly():
    _, adapter = run(numbered(10), numbered(11, eid=16), numbered(12), numbered(20), numbered(1), numbered(2))
    assert adapter.losses() == {"records_missed": 7}  # 13..19; a smaller number means the log was cleared


def test_a_replay_has_no_gaps_and_marks_every_event():
    events, adapter = run(numbered(10), numbered(20), replayed=True)
    assert adapter.losses() == {} and all(e.attributes["replayed"] is True for e in events)


def test_sysmons_own_error_event_is_counted():
    events, adapter = run(numbered(10, eid=255))
    assert events == [] and adapter.losses() == {"sensor_errors": 1}


def test_diagnostics_never_quote_the_event(caplog):
    secret = swap(sample(1, 1), ("w1_stage.ps1</Data>", "w1_stage.ps1 SECRET</Data>"))
    with caplog.at_level(logging.DEBUG):
        run(swap(secret, (">5133<", ">5133 SECRET<"), ("2026-11-20 10:00:10.081", "SECRET")), "<Event>SECRET")
    assert caplog.records and "SECRET" not in caplog.text


def test_diagnostics_are_rate_limited(caplog):
    with caplog.at_level(logging.WARNING):
        run(*["<broken"] * 2500)
    assert len(caplog.records) == 3  # the first, then at 1000 and 2000


def test_the_endpoint_id_is_checked():
    with pytest.raises(ValueError):
        SysmonAdapter([], "Windows VM")


# ------------------------------------------------------------------ the live reader
@pytest.mark.skipif(sys.platform == "win32", reason="the refusal on other systems")
def test_the_event_log_needs_windows():
    with pytest.raises(OSError):
        windows_event_log.EventLogChannel()


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows event log")
def test_the_reader_renders_real_records_and_starts_at_new_ones(monkeypatch):
    """Reads the Application log (readable without elevation); writes nothing."""
    channel = windows_event_log.EventLogChannel("Application")
    assert list(channel._next()) == []  # nothing that was already in the log
    channel.close()
    monkeypatch.setattr(windows_event_log, "_SUBSCRIBE_TO_FUTURE_EVENTS", 2)  # start at the oldest record instead
    channel = windows_event_log.EventLogChannel("Application")
    records = channel.records()
    texts = [next(records) for _ in range(40)]
    records.close()
    channel.close()
    assert all(t.startswith("<Event ") and t.endswith("</Event>") for t in texts) and len(set(texts)) == 40
    with pytest.raises(OSError) as caught:
        windows_event_log.EventLogChannel("No-Such-Channel/Operational")
    assert caught.value.winerror == 15007
