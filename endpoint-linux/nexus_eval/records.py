"""Core suppression records (design §6): an optional lab artifact, format 1.0 of the
suppression-record interface revision 3 (agreed with Core's owner; not a contract object,
it lives outside `contracts/`).

The reader checks the file and each record against itself. Exit 2 means a malformed file
or a record that contradicts itself, never a disagreement with the supplied incidents. As
rev 3 section 7 lists:
invalid JSON or encoding, a line that is neither record nor summary, a missing key, a
summary that is not last or not unique, a partial or wrong breakdown, a malformed digest or
id, one `occurrence_id` with different content (exact duplicate lines collapse), and,
not in section 7's list but our reading of sections 2-3: `bound_events` that do not match
`bindings`, an `occurrence_id` that the record's own fields do not give, a carried
`event` that does not match its entry, and a `matched_at_utc` that the carried events
contradict. A
value that is well-formed but unknown (`record_format_version`, `disposition`, `evidence`)
is not malformed: the record earns no credit, and it can make the runs of its endpoint and
rule provisional (context.py). Whether a record ties a run,
including its event digests, matched time and trigger, is decided against the incident
versions in context.py.
"""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from nexus_contracts.models import HostEvent

from .digest import SHA256_HEX, digest_matches, occurrence_identity
from .evidence import canonical_rules
from .inputs import (
    UTC_MILLIS,
    InputError,
    InputIO,
    finite_float,
    first_error_location,
    reject_constant,
    unique_keys,
    utc,
)

RECORD_FORMAT_VERSIONS = {"1.0"}
DISPOSITIONS = {"merged", "duplicate", "promoted", "rejected", "dropped_capacity", "unsupported"}
EVIDENCE_VALUES = {"complete", "partial", "none"}
BREAKDOWN = ("lost", "pending", "write_failed")
SHA256_PATTERN = r"^[0-9a-f]{64}$"
assert SHA256_HEX.pattern == SHA256_PATTERN[1:-1]


class Open(BaseModel):
    """Keys beyond format 1.0 are allowed here and refused for format 1.0 in the record."""

    model_config = ConfigDict(extra="allow", strict=True)


class Producer(Open):
    package: str
    version: str
    git_sha: str


class BoundEvent(Open):
    event_id: str = Field(min_length=1)
    event_sha256: str = Field(pattern=SHA256_PATTERN)
    # Optional in the format; Core never writes it. Only checked against this entry
    # (event_fits): M7 places and ties runs with the incident's event, never this one.
    event: dict[str, Any] | None = None

    def event_fits(self) -> bool:
        """Rev 3 section 2: a carried event is a HostEvent with this entry's event_id and
        digest. An absent event is not checked and is not an error."""
        if self.event is None:
            return True
        try:
            event = HostEvent.model_validate(self.event)
        except ValidationError:
            return False
        return event.event_id == self.event_id and digest_matches(event, self.event_sha256)


class SuppressionRecord(Open):
    record_format_version: str
    occurrence_id: str = Field(pattern=SHA256_PATTERN)
    producer: Producer
    endpoint_id: str = Field(min_length=1)
    os: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    root_process_instance_id: str = Field(min_length=1)
    counting_process_instance_id: str | None
    trigger_event_id: str = Field(min_length=1)
    matched_at_utc: str
    bindings: dict[str, str] = Field(min_length=1)
    bound_events: dict[str, BoundEvent]
    disposition: str
    reason: str | None
    incident_id: str | None
    incident_version: int | None = Field(ge=1)
    evidence: str | None
    already_represented: bool | None

    @model_validator(mode="after")
    def well_formed(self) -> "SuppressionRecord":
        if self.record_format_version in RECORD_FORMAT_VERSIONS:
            parts = [self, self.producer, *self.bound_events.values()]
            if any(part.model_extra for part in parts):
                raise ValueError("a key that format 1.0 does not have")
        if set(self.bound_events) != set(self.bindings) or any(
            self.bound_events[step].event_id != ref for step, ref in self.bindings.items()
        ):
            raise ValueError("bound_events must match bindings step for step")
        return self

    def identity(self) -> str:
        """The occurrence_id this record's own fields give (rev 3 section 3)."""
        return occurrence_identity(
            endpoint_id=self.endpoint_id,
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            root_process_instance_id=self.root_process_instance_id,
            counting_process_instance_id=self.counting_process_instance_id,
            trigger_event_id=self.trigger_event_id,
            matched_at_utc=self.matched_at_utc,
            bindings=self.bindings,
        )

    def matched_time(self) -> datetime | None:
        """matched_at_utc as a time, or None when it is not a real UTC-milliseconds time."""
        if not UTC_MILLIS.fullmatch(self.matched_at_utc):
            return None
        try:
            return utc(self.matched_at_utc)
        except ValueError:  # the shape of a date that does not exist
            return None

    def matched_time_fits_carried_events(self) -> bool:
        """Rev 3 section 2: matched_at_utc is the latest bound event's time. Checked here
        only against events the record itself carries (after event_fits): none may be
        later, and when all are carried the latest must equal it. Without carried events it
        is checked against the incident's events in context.py."""
        matched = self.matched_time()
        carried = [
            utc(HostEvent.model_validate(entry.event).timestamp_utc)
            for entry in self.bound_events.values()
            if entry.event is not None
        ]
        if matched is None or not carried:
            return True
        if len(carried) == len(self.bound_events):
            return max(carried) == matched
        return max(carried) <= matched

    def rule_known(self) -> bool:
        """(rule_id, rule_version) is a canonical rule of contracts/rules (rev 3 section 6)."""
        return (self.rule_id, self.rule_version) in canonical_rules()

    def diagnostic_oddities(self) -> list[str]:
        """Diagnostic fields whose VALUE is not what rev 3 section 2 describes. Counted for
        the report only: never validated, never credit, never provisional (section 6a,
        class 5). `producer.package` is not judged: other lab writers may name themselves."""
        if self.record_format_version not in RECORD_FORMAT_VERSIONS:
            return []
        found = []
        has_reason = self.disposition in {"rejected", "unsupported"}
        if self.reason is not None and (len(self.reason) > 500 or (
            self.disposition in DISPOSITIONS and not has_reason
        )):
            found.append("reason")
        if self.producer.git_sha != "unknown" and not re.fullmatch(r"[0-9a-f]{40}", self.producer.git_sha):
            found.append("git_sha")
        if self.already_represented is not None and (
            self.disposition == "promoted" or self.incident_id is None
        ):
            found.append("already_represented")
        return found

    def unknown_values(self) -> list[str]:
        """Well-formed values this reader does not know (rev 3 section 6): no credit."""
        unknown = []
        if self.record_format_version not in RECORD_FORMAT_VERSIONS:
            unknown.append("record_format_version")
        if self.disposition not in DISPOSITIONS:
            unknown.append("disposition")
        if self.evidence is not None and self.evidence not in EVIDENCE_VALUES:
            unknown.append("evidence")
        return unknown


@dataclass
class Entry:
    record: SuppressionRecord
    line: int  # first line holding this occurrence


@dataclass
class RecordFile:
    name: str
    sha256: str
    record_lines: int
    summary_line: dict[str, int] | None
    complete: bool
    entries: list[Entry] = field(default_factory=list)
    # Filled by context.resolve_context, which needs the incidents: records M7 could not
    # verify that cast doubt on uniqueness for their endpoint and rule.
    unverifiable: int = 0

    @property
    def unknown_value_records(self) -> int:
        """Records with an unknown value or an unknown (rule_id, rule_version)."""
        return sum(
            bool(entry.record.unknown_values()) or not entry.record.rule_known()
            for entry in self.entries
        )

    def summary(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "sha256": self.sha256,
            "record_lines": self.record_lines,
            "occurrences": len(self.entries),
            "records_file_complete": self.complete,
        }
        if self.summary_line is not None:
            result.update(
                (key, value) for key, value in self.summary_line.items() if key != "records"
            )
        if self.unknown_value_records:
            result["records_with_unknown_values"] = self.unknown_value_records
        if self.unverifiable:
            result["unverifiable_records"] = self.unverifiable
        oddities = Counter(name for entry in self.entries for name in entry.record.diagnostic_oddities())
        if oddities:
            result["diagnostic_field_oddities"] = {
                "records": sum(bool(entry.record.diagnostic_oddities()) for entry in self.entries),
                **dict(sorted(oddities.items())),
            }
        return result

    def ref(self, entry: Entry) -> dict[str, Any]:
        record = entry.record
        result = {
            "file": self.name,
            "sha256": self.sha256,
            "line": entry.line,
            "occurrence_id": record.occurrence_id,
            "rule_id": record.rule_id,
            "trigger_event_id": record.trigger_event_id,
            "matched_at_utc": record.matched_at_utc,
        }
        if record.incident_version is not None:
            result["incident_version"] = record.incident_version
        return result


def canonical_line(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def summary_counts(value: dict[str, Any]) -> dict[str, int] | None:
    """The closing line's counts, or None when it is malformed (rev 3 section 2): records and
    recording_failures, optionally all three of lost, pending and write_failed summing to
    recording_failures."""
    keys = set(value) - {"kind"}
    if keys not in (
        {"records", "recording_failures"},
        {"records", "recording_failures", *BREAKDOWN},
    ):
        return None
    if any(type(count) is not int or count < 0 for key, count in value.items() if key != "kind"):
        return None
    if len(keys) > 2 and sum(value[key] for key in BREAKDOWN) != value["recording_failures"]:
        return None
    order = ("records", "recording_failures", *BREAKDOWN)
    return {key: value[key] for key in order if key in value}


def load_records(path: Path) -> RecordFile:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputIO(f"INPUT_IO: cannot read suppression records ({exc.strerror})") from None

    def malformed(detail: str) -> InputError:
        return InputError(f"INVALID_SUPPRESSION_RECORD: {path.name}, {detail}")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise malformed("not UTF-8") from None
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    values: list[tuple[int, dict[str, Any]]] = []
    for number, line in enumerate(lines, start=1):
        try:
            value = json.loads(
                line,
                object_pairs_hook=unique_keys,
                parse_constant=reject_constant,
                parse_float=finite_float,
            )
            json.dumps(value, ensure_ascii=False).encode("utf-8")  # no lone surrogate
        except (ValueError, RecursionError):
            raise malformed(f"line {number} is not a JSON object") from None
        if not isinstance(value, dict):
            raise malformed(f"line {number} is not a JSON object")
        values.append((number, value))

    summaries = [(number, value) for number, value in values if "kind" in value]
    records = [(number, value) for number, value in values if "kind" not in value]
    if len(summaries) > 1:
        raise malformed(f"summary lines {summaries[0][0]} and {summaries[1][0]}; one is allowed")
    counts = None
    if summaries:
        number, value = summaries[0]
        counts = summary_counts(value) if value["kind"] == "summary" else None
        if counts is None:
            raise malformed(f"line {number} is neither a record nor a valid summary")
        if number != len(values):
            raise malformed(f"summary on line {number} is not the last line")
    # Complete only with the summary last, counting every record line, and zero failures.
    complete = counts is not None and (counts["records"], counts["recording_failures"]) == (
        len(records),
        0,
    )

    by_occurrence: dict[str, tuple[Entry, str]] = {}
    for number, value in records:
        try:
            record = SuppressionRecord.model_validate(value)
        except ValidationError as exc:
            raise malformed(f"line {number}, check failed at {first_error_location(exc)}") from None
        # Held only for a known format: another format may identify differently (no credit).
        if (
            record.record_format_version in RECORD_FORMAT_VERSIONS
            and record.occurrence_id != record.identity()
        ):
            raise malformed(f"line {number}, occurrence_id does not match the record's fields")
        if record.record_format_version in RECORD_FORMAT_VERSIONS and not all(
            entry.event_fits() for entry in record.bound_events.values()
        ):
            raise malformed(f"line {number}, a bound event does not match its entry")
        if (
            record.record_format_version in RECORD_FORMAT_VERSIONS
            and not record.matched_time_fits_carried_events()
        ):
            raise malformed(f"line {number}, matched_at_utc contradicts the record's own events")
        content = canonical_line(value)
        prior = by_occurrence.get(record.occurrence_id)
        if prior is None:
            by_occurrence[record.occurrence_id] = (Entry(record, number), content)
        elif prior[1] != content:
            raise InputError(
                f"CONFLICTING_SUPPRESSION_RECORD: {path.name}, lines {prior[0].line} and {number}"
            )
    return RecordFile(
        name=path.name,
        sha256=sha256(raw).hexdigest(),
        record_lines=len(records),
        summary_line=counts,
        complete=complete,
        entries=[entry for entry, _ in by_occurrence.values()],
    )
