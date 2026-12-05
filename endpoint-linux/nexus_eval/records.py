"""Core suppression records (design §6): an optional, versioned lab artifact.

Not a contract object: Anas decided records live outside `contracts/` (design §12a).
Core's recorder is part of PR #25 (A4b-B, not merged when this was written). Its records
use another format (other field and disposition names, no bound events), which this
reader does not accept: the Core/M7 record interface is pending agreement. Until then this
reader follows the design's field table and is tested only with SYNTHETIC records. Fields
the design leaves open are listed in the package README ("Suppression records") as
questions for the Core owner.
"""

import json
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from nexus_contracts import HostEvent
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .inputs import (
    SINGLE_PROCESS_SCENARIOS,
    UTC_MILLIS,
    InputError,
    InputIO,
    finite_float,
    first_error_location,
    reject_constant,
    unique_keys,
    utc,
)

RECORD_FORMAT_VERSIONS = {"1.0"}  # TODO(Anas): accepted versions (design question)


class SuppressionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    record_format_version: str
    occurrence_id: str = Field(min_length=1)
    producer: Any  # copied unread; its shape is an open question for Core's owner
    endpoint_id: str = Field(min_length=1)
    os: Literal["linux", "windows"]
    rule_id: str = Field(min_length=1)
    rule_version: str | None = None
    root_process_instance_id: str = Field(min_length=1)
    counting_process_instance_id: str | None = None
    trigger_event_id: str = Field(min_length=1)
    matched_at_utc: str
    bindings: dict[str, str] = Field(min_length=1)
    bound_events: dict[str, HostEvent]
    disposition: Literal["added_as_context", "truncated", "refused", "promoted"]
    incident_id: str | None = None
    incident_version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def self_consistent(self) -> "SuppressionRecord":
        if self.record_format_version not in RECORD_FORMAT_VERSIONS:
            raise ValueError("unsupported record_format_version")
        if not UTC_MILLIS.fullmatch(self.matched_at_utc):
            raise ValueError("matched_at_utc must be UTC with milliseconds and Z")
        if set(self.bound_events) != set(self.bindings) or any(
            self.bound_events[step].event_id != ref for step, ref in self.bindings.items()
        ):
            raise ValueError("bound_events must match bindings step for step")
        if self.trigger_event_id not in self.bindings.values():
            raise ValueError("trigger_event_id is not one of the bindings")
        latest = max(utc(event.timestamp_utc) for event in self.bound_events.values())
        if utc(self.matched_at_utc) != latest:
            raise ValueError("matched_at_utc is not the latest bound event time")
        if self.rule_id == SINGLE_PROCESS_SCENARIOS["L3"] and not self.counting_process_instance_id:
            raise ValueError("a threshold record needs counting_process_instance_id")
        if self.disposition == "added_as_context" and (
            self.incident_id is None or self.incident_version is None
        ):
            raise ValueError("added_as_context needs incident_id and incident_version")
        return self


@dataclass
class Entry:
    record: SuppressionRecord
    line: int  # first line holding this occurrence


@dataclass
class RecordFile:
    name: str
    sha256: str
    record_lines: int
    recording_failures: int | None
    complete: bool
    entries: list[Entry] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "sha256": self.sha256,
            "record_lines": self.record_lines,
            "occurrences": len(self.entries),
            "records_file_complete": self.complete,
        }
        if self.recording_failures is not None:
            result["recording_failures"] = self.recording_failures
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


def is_summary(value: dict[str, Any]) -> bool:
    """PROVISIONAL (until Anas confirms): the recorder's closing summary line."""
    return value.get("kind") == "summary"


def summary_counts(value: dict[str, Any]) -> tuple[int, int] | None:
    records, failures = value.get("records"), value.get("recording_failures")
    if set(value) != {"kind", "records", "recording_failures"} or any(
        type(count) is not int or count < 0 for count in (records, failures)
    ):
        return None
    return records, failures


def load_records(path: Path) -> RecordFile:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputIO(f"INPUT_IO: cannot read suppression records ({exc.strerror})") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError(f"INVALID_SUPPRESSION_RECORD: {path.name}, not UTF-8") from None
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
            json.dumps(value, ensure_ascii=False).encode("utf-8")
        except (ValueError, RecursionError):
            raise InputError(
                f"INVALID_SUPPRESSION_RECORD: {path.name}, line {number} is not a JSON object"
            ) from None
        if not isinstance(value, dict):
            raise InputError(
                f"INVALID_SUPPRESSION_RECORD: {path.name}, line {number} is not a JSON object"
            )
        values.append((number, value))

    summaries = [(number, value) for number, value in values if is_summary(value)]
    records = [(number, value) for number, value in values if not is_summary(value)]
    # Complete only with exactly one valid summary, on the last line, counting every
    # record line and reporting zero failures (design §6, rev 5).
    counts = summary_counts(summaries[0][1]) if len(summaries) == 1 else None
    complete = (
        counts is not None
        and summaries[0][0] == len(values)
        and counts == (len(records), 0)
    )

    by_occurrence: dict[str, tuple[Entry, str]] = {}
    for number, value in records:
        try:
            record = SuppressionRecord.model_validate(value)
        except ValidationError as exc:
            raise InputError(
                f"INVALID_SUPPRESSION_RECORD: {path.name}, line {number}, "
                f"check failed at {first_error_location(exc)}"
            ) from None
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
        recording_failures=counts[1] if counts else None,
        complete=complete,
        entries=[entry for entry, _ in by_occurrence.values()],
    )
