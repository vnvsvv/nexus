"""Turn Sysmon event XML into canonical NEXUS host events (field table: lab/sysmon/README.md section 5).

Read by field name, never by position. ``ProcessGuid``, ``UtcTime`` and ``Image`` are required, everything else is
optional. Other event ids are ignored. Diagnostics carry a reason, an event id and a count, never event content.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections import Counter, OrderedDict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

from nexus_contracts import (
    DnsInfo,
    FileInfo,
    HostEvent,
    NetworkInfo,
    new_event_id,
    validate_against_schema,
)

_LOG = logging.getLogger(__name__)

PROVIDER = "Microsoft-Windows-Sysmon"
_TYPES = {
    1: "process_start",
    3: "network_connect",
    5: "process_exit",
    11: "file_access",
    22: "dns_query",
    23: "file_access",  # not enabled by the NEXUS profiles; tolerated with the same mapping as 26
    26: "file_access",
}
_SENSOR_ERROR = 255
_UNKNOWN_BINARY = "<unknown>"
_MAX_XML_CHARS = 1024 * 1024
_MAX_PIDS = 50_000
_LOG_EVERY = 1000
_GUID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")
_NO_GUID = "{00000000-0000-0000-0000-000000000000}"
_TIME = re.compile(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.(\d+))?Z?")
_SHA256 = re.compile(r"(?:^|,)SHA256=([0-9A-Fa-f]{64})(?:,|$)")
# Characters (raw or as references) that Windows can log but XML 1.0 forbids.
_BAD_CHARS = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_CHAR_REF = re.compile(r"&#(x[0-9a-fA-F]+|[0-9]+);")


class _Rejected(ValueError):
    """The record cannot be represented; the text is a fixed reason code."""


@dataclass(frozen=True, slots=True)
class _Live:
    instance_id: str
    binary: str
    started: str


def _valid_ref(match: re.Match[str]) -> str:
    digits = match.group(1)
    code = int(digits[1:], 16) if digits[0] == "x" else int(digits)
    return match.group(0) if code <= 0x10FFFF and not _BAD_CHARS.match(chr(code)) else "\ufffd"


def _parse(text: str) -> tuple[ElementTree.Element, bool]:
    """The root element, and whether forbidden characters had to be replaced by U+FFFD. Without that repair one control
    character in a command line would be enough to hide the event."""
    if len(text) > _MAX_XML_CHARS:
        raise _Rejected("record_too_large")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise _Rejected("invalid_xml")
    try:
        return ElementTree.fromstring(text), False
    except (ElementTree.ParseError, UnicodeError):
        pass
    try:
        return ElementTree.fromstring(_CHAR_REF.sub(_valid_ref, _BAD_CHARS.sub("\ufffd", text))), True
    except (ElementTree.ParseError, UnicodeError):
        raise _Rejected("invalid_xml") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(root: ElementTree.Element, name: str) -> Iterable[ElementTree.Element]:
    return next((child for child in root if _local(child.tag) == name), ())


def _integer(value: str | None) -> int | None:
    return int(value) if value is not None and value.isascii() and value.isdigit() else None


def _timestamp(value: str | None) -> str:
    match = _TIME.fullmatch(value or "")
    if match is None:
        raise _Rejected("invalid_time")
    day, clock, fraction = match.groups()
    try:
        datetime.fromisoformat(f"{day}T{clock}")
    except ValueError:
        raise _Rejected("invalid_time") from None
    return f"{day}T{clock}.{(fraction or '')[:3].ljust(3, '0')}Z"


def _guid(value: str | None) -> str | None:
    """The ProcessGuid in one spelling; None when it is missing or all zero (Sysmon's "unknown process")."""
    if not value:
        return None
    guid = value.lower()
    if not _GUID.fullmatch(guid):
        raise _Rejected("invalid_process_guid")
    return None if guid == _NO_GUID else guid


def _address(value: str | None) -> str:
    try:
        ip = ipaddress.ip_address(value or "")
    except ValueError:
        raise _Rejected("invalid_network_tuple") from None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _network(data: Mapping[str, str]) -> NetworkInfo:
    protocol, initiated = data.get("Protocol", "").upper(), data.get("Initiated", "").lower()
    ports = [_integer(data.get(name)) for name in ("SourcePort", "DestinationPort")]
    if protocol not in ("TCP", "UDP") or any(port is None or port > 65535 for port in ports):
        raise _Rejected("invalid_network_tuple")
    if initiated not in ("true", "false"):
        raise _Rejected("invalid_network_direction")
    return NetworkInfo(
        protocol=protocol,
        src_ip=_address(data.get("SourceIp")),
        src_port=ports[0],
        dst_ip=_address(data.get("DestinationIp")),
        dst_port=ports[1],
        direction="outbound" if initiated == "true" else "inbound",
    )


def _answers(results: str | None) -> list[str]:
    """The addresses in Sysmon's ``QueryResults`` (``type:  5 name;::ffff:192.0.2.1;``); other entries are names."""
    found: list[str] = []
    for part in (results or "").split(";"):
        try:
            address = _address(part.strip())
        except _Rejected:
            continue
        if address not in found:
            found.append(address)
    return found


def xml_files(path: Path) -> Iterator[str]:
    """Saved records, one ``<Event>`` per file, ordered by file name (``path``: a folder or one file)."""
    files = sorted(path.glob("*.xml")) if path.is_dir() else [path]
    for file in files:
        yield file.read_text(encoding="utf-8-sig", errors="replace")


class SysmonAdapter:
    """``Adapter`` for ``nexus_endpoint_core.agent.Agent``: ``records`` is ``EventLogChannel().records()`` or
    ``xml_files(...)``. ``replayed`` marks every event (``attributes.replayed``), so an incident shows it was not live.
    """

    def __init__(self, records: Iterable[str], endpoint_id: str = "windows-vm-01", *, replayed: bool = False) -> None:
        if not re.fullmatch(r"[a-z0-9-]+", endpoint_id):
            raise ValueError("invalid endpoint_id")
        self.endpoint_id = endpoint_id
        self.replayed = replayed
        self.emitted = 0
        self.finished = False  # the records ended without an error (replay only)
        self._records = records
        self._losses: Counter[str] = Counter()
        self._last_record: int | None = None
        self._live: OrderedDict[int, _Live] = OrderedDict()

    def losses(self) -> dict[str, int]:
        """What did not become an event: ``records_rejected`` (unusable), ``records_missed`` (record numbers skipped by
        the log, live only), ``sensor_errors`` (Sysmon event 255, which can mean drops inside Sysmon)."""
        return dict(self._losses)

    def events(self) -> Iterator[HostEvent]:
        for text in self._records:
            eid: int | None = None
            try:
                root, repaired = _parse(text)
                system = {_local(child.tag): child for child in _children(root, "System")}
                provider = system.get("Provider")
                if provider is None or provider.get("Name") != PROVIDER:
                    continue
                number = system.get("EventID")
                eid = _integer((number.text or "").strip()) if number is not None else None
                record = system.get("EventRecordID")
                record_id = _integer((record.text or "").strip()) if record is not None else None
                self._check_sequence(record_id, eid)
                if eid == _SENSOR_ERROR:
                    self._lost("sensor_errors", "sysmon_error_event", eid)
                if eid not in _TYPES:
                    continue
                data = {
                    item.get("Name", ""): (item.text or "").strip()
                    for item in _children(root, "EventData")
                    if _local(item.tag) == "Data"
                }
                event = self._normalize(eid, data, record_id, repaired)
            except _Rejected as exc:
                self._lost("records_rejected", str(exc), eid)
                continue
            except ValueError:  # pydantic's ValidationError included: its text would quote the event
                self._lost("records_rejected", "host_event_invalid", eid)
                continue
            self.emitted += 1
            yield event
        self.finished = True

    # ------------------------------------------------------------------ accounting
    def _check_sequence(self, record_id: int | None, eid: int | None) -> None:
        """The log numbers its records one by one, so a jump is the exact number never delivered to us. A number that
        does not grow means the log was cleared."""
        if self.replayed or record_id is None:
            return
        last, self._last_record = self._last_record, record_id
        if last is not None and record_id > last + 1:
            self._lost("records_missed", "event_log_gap", eid, record_id - last - 1)

    def _lost(self, name: str, reason: str, eid: int | None, count: int = 1) -> None:
        before = self._losses[name]
        self._losses[name] += count
        if before == 0 or before // _LOG_EVERY != self._losses[name] // _LOG_EVERY:
            _LOG.warning(
                json.dumps(
                    {"sensor": "sysmon", "reason": reason, "sensor_event_id": eid, "counter": name,
                     "total": self._losses[name]}
                )  # fmt: skip
            )

    # ------------------------------------------------------------------ mapping
    def _normalize(self, eid: int, data: Mapping[str, str], record_id: int | None, repaired: bool) -> HostEvent:
        timestamp = _timestamp(data.get("UtcTime"))
        image = data.get("Image")
        if not image:
            raise _Rejected("missing_image")
        binary = _UNKNOWN_BINARY if image == "<unknown process>" else image
        pid = _integer(data.get("ProcessId")) or 0  # 0 is the graph's own "unknown"
        attributes: dict[str, object] = {"sensor": "sysmon", "sensor_event_id": eid}
        if record_id is not None:
            attributes["raw_ref"] = f"sysmon:{record_id}"
        if repaired:
            attributes["invalid_characters_replaced"] = True
        if self.replayed:
            attributes["replayed"] = True

        guid = _guid(data.get("ProcessGuid"))
        if guid is not None:
            instance_id = f"{self.endpoint_id}:{guid}"
            attributes["identity_resolution"] = "native"
        else:
            instance_id = self._by_pid(pid, binary, timestamp)
            attributes["identity_resolution"] = "pid_start_time"

        facts: dict[str, object] = {}
        if eid == 1:
            if guid is None:
                raise _Rejected("missing_process_guid")
            facts = self._start(data, timestamp, attributes)
            self._remember(pid, _Live(instance_id, binary, timestamp))
        elif eid == 3:
            facts["network"] = _network(data)
            attributes["initiated"] = data["Initiated"].lower() == "true"
        elif eid == 5:
            live = self._live.get(pid)
            if live is not None and live.instance_id == instance_id:
                del self._live[pid]
        elif eid == 22:
            query = data.get("QueryName")
            if not query:
                raise _Rejected("missing_dns_query")
            facts["dns"] = DnsInfo(query=query, answers=_answers(data.get("QueryResults")))
        else:
            path = data.get("TargetFilename")
            if not path:
                raise _Rejected("missing_file_path")
            # Sysmon cannot tell a new file from an overwritten one: 11 is always "create".
            facts["file"] = FileInfo(path=path, operation="create" if eid == 11 else "delete")

        event = HostEvent(
            event_id=new_event_id(self.endpoint_id),
            endpoint_id=self.endpoint_id,
            os="windows",
            timestamp_utc=timestamp,
            event_type=_TYPES[eid],
            process_instance_id=instance_id,
            pid=pid,
            binary=binary,
            user=data.get("User") or None,
            attributes=attributes,
            **facts,
        )
        if validate_against_schema("host_event", event.model_dump(mode="json", by_alias=True, exclude_none=True)):
            raise _Rejected("host_event_schema_invalid")
        return event

    def _start(self, data: Mapping[str, str], timestamp: str, attributes: dict[str, object]) -> dict[str, object]:
        """Only event 1 names the parent. Nothing else may claim one: the incident builder would show it as reported by
        the sensor."""
        parent = _guid(data.get("ParentProcessGuid"))
        if parent is None:
            attributes["parent_unresolved"] = "sysmon_parent_guid_missing"
        digest = _SHA256.search(data.get("Hashes", ""))
        return {
            "parent_process_instance_id": f"{self.endpoint_id}:{parent}" if parent else None,
            "ppid": _integer(data.get("ParentProcessId")),
            "command_line": data.get("CommandLine") or None,
            "sha256": digest.group(1).lower() if digest else None,
            "process_start_time_utc": timestamp,
        }

    def _by_pid(self, pid: int, binary: str, timestamp: str) -> str:
        """The process that holds ``pid`` according to events 1 and 5, if the executable and the start time agree."""
        live = self._live.get(pid) if pid > 0 else None
        if live is None or live.binary.lower() != binary.lower() or live.started > timestamp:
            raise _Rejected("process_not_identified")
        return live.instance_id

    def _remember(self, pid: int, live: _Live) -> None:
        if pid <= 0:
            return
        self._live[pid] = live
        self._live.move_to_end(pid)
        while len(self._live) > _MAX_PIDS:
            self._live.popitem(last=False)
