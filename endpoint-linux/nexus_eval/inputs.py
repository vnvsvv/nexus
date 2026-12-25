"""Local manifest validation and canonical Incident loading."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from nexus_contracts import Incident, ServerIncidentView, validate_against_schema
from nexus_contracts.models import Direction, Proto

Pid = Annotated[int, Field(gt=0)]
Port = Annotated[int, Field(gt=0, le=65535)]
Text = Annotated[str, Field(min_length=1)]
FileOperation = Literal["read", "write", "create", "delete", "rename", "execute"]
SINGLE_PROCESS_SCENARIOS = {"L2": "NX-LIN-003", "L3": "NX-LIN-002"}
UTC_MILLIS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
DATE_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
)


class InputError(ValueError):
    """Input failure with a diagnostic safe to print."""


class InputIO(OSError):
    """Input file could not be read."""


def utc(value: str) -> datetime:
    return datetime.fromisoformat(value[:-1] + "Z" if value.endswith("z") else value)


def address(value: str) -> str:
    return str(ip_address(value))


class LocalInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("start_utc", "end_utc", "observed_at_utc", check_fields=False)
    @classmethod
    def timestamp(cls, value: str | None) -> str | None:
        if value is not None:
            if not UTC_MILLIS.fullmatch(value):
                raise ValueError("expected UTC milliseconds")
            utc(value)
        return value

    @field_validator("src_ip", "dst_ip", check_fields=False)
    @classmethod
    def ip(cls, value: str | None) -> str | None:
        return address(value) if value is not None else None

    @field_validator(
        "binary", "invoked_binary", "root_binary", "path", check_fields=False
    )
    @classmethod
    def absolute_path(cls, value: str | None) -> str | None:
        if value is not None and (not value.startswith("/") or "\0" in value):
            raise ValueError("expected an absolute Linux path")
        return value


class Step(LocalInput):
    pid: Pid
    start_utc: str | None = None
    end_utc: str | None = None


class Process(Step):
    kind: Literal["process"]
    binary: Text | None = None
    parent_pid: Annotated[int, Field(ge=0)] | None = None
    role: Text | None = None
    invoked_binary: Text | None = None
    observed_at_utc: str | None = None
    start_ticks: Annotated[int, Field(ge=0)] | None = None
    wait_status: int | None = None
    returncode: int | None = None

    @property
    def binaries(self) -> set[str]:
        return {self.binary, self.invoked_binary} - {None}


class File(Step):
    kind: Literal["file"]
    path: Text
    operation: FileOperation


class Connection(Step):
    kind: Literal["connection"]
    protocol: Proto | None = None
    direction: Direction | None = None
    src_ip: str | None = None
    src_port: Port | None = None
    dst_ip: str | None = None
    dst_port: Port | None = None
    observed_by: Text | None = None
    http_status: Annotated[int, Field(ge=100, le=599)] | None = None


class Target(LocalInput):
    dst_ip: Text
    dst_port: Port


class Attempt(Step):
    start_utc: str
    end_utc: str
    target: Target
    outcome: Literal["established", "refused", "timeout", "error", "unknown"]
    connection_step: Annotated[int, Field(ge=0)] | None = None


class Manifest(LocalInput):
    scenario: Text
    endpoint_id: Annotated[str, Field(pattern=r"^[a-z0-9-]+$")]
    start_utc: str
    end_utc: str
    root_pid: Pid | None = None
    root_binary: Text | None = None
    target: Target | None = None
    steps: list[Annotated[Process | File | Connection, Field(discriminator="kind")]]
    connection_observed: bool | None = None
    planned_targets: list[Target] = Field(default_factory=list)
    attempts: list[Attempt] = Field(default_factory=list)

    @model_validator(mode="after")
    def root_and_legacy_fields(self) -> "Manifest":
        if (self.root_pid is None) != (self.root_binary is None):
            raise ValueError("root PID and binary must be supplied together")
        if self.scenario not in SINGLE_PROCESS_SCENARIOS:
            if self.root_pid is None or self.target is None:
                raise ValueError("legacy manifests require the root pair and target")
            if any(
                isinstance(step, Process) and step.binary is None for step in self.steps
            ):
                raise ValueError("legacy process observations require a binary")
        return self

    def bounds(self, step: Step) -> tuple[datetime, datetime]:
        return (
            utc(step.start_utc or self.start_utc),
            utc(step.end_utc or self.end_utc),
        )

    def observed_binaries(self, process: Process) -> set[str]:
        if self.scenario in SINGLE_PROCESS_SCENARIOS:
            return {process.binary} if process.binary is not None else set()
        return process.binaries


@dataclass
class Run:
    source: dict[str, str]
    manifest: Manifest
    processes: dict[int, Process]
    activity_owners: dict[int, int]
    root: int | None

    def parent_observations(self, child: int) -> list[int]:
        step = self.processes[child]
        lo, hi = self.manifest.bounds(step)
        if step.observed_at_utc:
            hi = utc(step.observed_at_utc)
        return [
            index
            for index, parent in self.processes.items()
            if parent.pid == step.parent_pid
            and max(lo, self.manifest.bounds(parent)[0])
            <= min(hi, self.manifest.bounds(parent)[1])
        ]


@dataclass
class Version:
    incident: Incident
    input_indices: list[int]


def unique_keys(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_: str) -> None:
    raise ValueError("non-finite JSON number")


def finite_float(text: str) -> float:
    value = float(text)
    if not isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def read_json(path: Path) -> tuple[object, dict[str, str]]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputIO(f"INPUT_IO: cannot read input file ({exc.strerror})") from None
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_keys,
            parse_constant=reject_constant,
            parse_float=finite_float,
        )
        # Reject escaped lone surrogates as well as invalid UTF-8 in the source.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except json.JSONDecodeError as exc:
        raise InputError(
            f"INVALID_JSON: {path.name}, line {exc.lineno}, column {exc.colno}"
        ) from None
    except (ValueError, RecursionError):
        raise InputError(
            f"INVALID_JSON: {path.name}, invalid JSON encoding or structure"
        ) from None
    return value, {"name": path.name, "sha256": sha256(raw).hexdigest()}


def first_error_location(exc: ValidationError) -> str:
    location = exc.errors(include_input=False, include_context=False)[0]["loc"]
    return "/".join(map(str, location)) or "<root>"


def validate_incident_times(incident: Incident, label: str) -> None:
    # jsonschema's date-time format checker is optional in the shared install.
    records: list[tuple[str, BaseModel, tuple[str, ...]]] = [
        ("", incident, ("detected_at_utc", "updated_at_utc"))
    ]
    records.extend(
        (f"rule_matches/{i}/", match, ("matched_at_utc",))
        for i, match in enumerate(incident.rule_matches)
    )
    records.extend(
        (f"process_nodes/{i}/", node, ("start_time_utc", "end_time_utc"))
        for i, node in enumerate(incident.process_nodes)
    )
    records.extend(
        (
            f"evidence/{i}/event/",
            item.event,
            ("timestamp_utc", "process_start_time_utc"),
        )
        for i, item in enumerate(incident.evidence)
    )
    records.extend(
        (f"connections/{i}/", conn, ("first_seen_utc", "last_seen_utc"))
        for i, conn in enumerate(incident.connections)
    )
    for location, record, fields in records:
        for field in fields:
            value = getattr(record, field)
            if value is None:
                continue
            try:
                if not DATE_TIME.fullmatch(value):
                    raise ValueError
                utc(value)
            except ValueError:
                raise InputError(
                    f"{label}, invalid date-time at {location}{field}"
                ) from None


def check_incident(row: object, invalid: str) -> Incident:
    """One canonical Incident: shared schema, strict model and date-times."""
    if not isinstance(row, dict):
        raise InputError(f"{invalid}, expected a canonical Incident object")
    errors = validate_against_schema("incident", row)
    if errors:
        location = errors[0].split(": ", 1)[0]
        raise InputError(f"{invalid}, canonical schema check failed at {location}")
    try:
        incident = Incident.model_validate(row, strict=True)
    except ValidationError as exc:
        raise InputError(
            f"{invalid}, canonical model check failed at {first_error_location(exc)}"
        ) from None
    validate_incident_times(incident, invalid)
    return incident


def load_incidents(path: Path) -> tuple[dict[str, str], dict[str, list[Version]]]:
    raw, source = read_json(path)
    rows = raw if isinstance(raw, list) else [raw]
    groups: dict[str, dict[int, Version]] = defaultdict(dict)
    for index, row in enumerate(rows):
        invalid = f"INVALID_INCIDENT: input index {index}"
        incident = check_incident(row, invalid)
        versions = groups[incident.incident_id]
        prior = versions.get(incident.incident_version)
        if prior is None:
            versions[incident.incident_version] = Version(incident, [index])
        elif prior.incident != incident:
            raise InputError(
                f"CONFLICTING_INCIDENT_VERSION: input indices {prior.input_indices[0]} and {index}"
            )
        else:
            prior.input_indices.append(index)
    return source, {
        key: [versions[number] for number in sorted(versions)]
        for key, versions in sorted(groups.items())
    }


def json_paths(path: Path, code: str, noun: str) -> list[Path]:
    """One file, or the immediate *.json files of a directory sorted by name."""
    try:
        if path.is_dir():
            paths = sorted(
                p for p in path.iterdir() if p.suffix == ".json" and p.is_file()
            )
            if not paths:
                raise InputError(f"{code}: directory contains no JSON files")
            return paths
    except OSError as exc:
        raise InputIO(f"INPUT_IO: cannot list {noun} ({exc.strerror})") from None
    return [path]


def manifest_paths(path: Path) -> list[Path]:
    return json_paths(path, "INVALID_MANIFEST", "manifests")


@dataclass
class View:
    """One saved ServerIncidentView (GET /incidents/{id}) and where it came from."""

    view: ServerIncidentView
    file: str
    index: int  # position in its file (0 for a file holding one object)
    input_index: int  # position across all view files, in file order


def load_views(paths: list[Path]) -> tuple[list[dict[str, object]], list[View]]:
    """Validate saved views with the shared schema and model. One view per incident."""
    sources: list[dict[str, object]] = []
    views: list[View] = []
    seen: dict[str, str] = {}
    for path in paths:
        raw, source = read_json(path)
        rows = raw if isinstance(raw, list) else [raw]
        sources.append({**source, "views": len(rows)})
        for index, row in enumerate(rows):
            where = f"{source['name']} index {index}"
            invalid = f"INVALID_VIEW: {where}"
            if not isinstance(row, dict):
                raise InputError(f"{invalid}, expected a ServerIncidentView object")
            check_incident(row.get("incident"), f"{invalid}, incident")
            errors = validate_against_schema("server_incident_view", row)
            if errors:
                location = errors[0].split(": ", 1)[0]
                raise InputError(f"{invalid}, view schema check failed at {location}")
            try:
                view = ServerIncidentView.model_validate(row, strict=True)
            except ValidationError as exc:
                raise InputError(
                    f"{invalid}, view model check failed at {first_error_location(exc)}"
                ) from None
            validate_server_times(view, invalid)
            ids = [c.connection_id for c in view.server.correlations]
            if len(ids) != len(set(ids)):
                raise InputError(f"{invalid}, two correlations for one connection_id")
            key = view.incident.incident_id
            if key in seen:
                raise InputError(
                    f"DUPLICATE_INCIDENT_VIEW: {seen[key]} and {where} hold the same"
                    " incident; supply one view per incident"
                )
            seen[key] = where
            views.append(View(view, source["name"], index, len(views)))
    return sources, views


def validate_server_times(view: ServerIncidentView, invalid: str) -> None:
    server = view.server
    values = [("server/received_at_utc", server.received_at_utc)]
    values += [
        (f"server/correlations/{i}/updated_utc", c.updated_utc)
        for i, c in enumerate(server.correlations)
    ]
    for i, item in enumerate(server.network_evidence):
        gateway = item.gateway_connection
        values += [
            (
                f"server/network_evidence/{i}/gateway_connection/first_seen_utc",
                gateway.first_seen_utc,
            ),
            (
                f"server/network_evidence/{i}/gateway_connection/last_seen_utc",
                gateway.last_seen_utc,
            ),
        ]
    for location, value in values:
        if value is None:
            continue
        try:
            if not DATE_TIME.fullmatch(value):
                raise ValueError
            utc(value)
        except ValueError:
            raise InputError(f"{invalid}, invalid date-time at {location}") from None


def validate_run(manifest: Manifest, source: dict[str, str]) -> Run:
    def invalid(reason: str) -> InputError:
        return InputError(f"INVALID_MANIFEST: {source['name']}, {reason}")

    start, end = utc(manifest.start_utc), utc(manifest.end_utc)
    if start > end:
        raise invalid("reversed run bounds")
    processes: dict[int, Process] = {}
    by_pid: dict[int, list[int]] = defaultdict(list)
    seen: set[str] = set()
    for index, step in enumerate(manifest.steps):
        lo, hi = manifest.bounds(step)
        if not start <= lo <= hi <= end:
            raise invalid(f"steps/{index}: time bounds outside the run or reversed")
        if isinstance(step, Process):
            if step.observed_at_utc and not lo <= utc(step.observed_at_utc) <= hi:
                raise invalid(f"steps/{index}: observation outside process bounds")
            if step.parent_pid == step.pid:
                raise invalid(f"steps/{index}: process is its own parent")
            for old in by_pid[step.pid]:
                old_lo, old_hi = manifest.bounds(processes[old])
                if lo <= old_hi and old_lo <= hi:
                    raise invalid(
                        f"steps/{index}: overlapping or duplicate process PID observations"
                    )
            processes[index] = step
            by_pid[step.pid].append(index)
        fingerprint = json.dumps(
            step.model_dump(exclude={"observed_by", "http_status"}, exclude_none=True),
            sort_keys=True,
        )
        if fingerprint in seen:
            raise invalid(f"steps/{index}: duplicate observation")
        seen.add(fingerprint)

    root_candidates = by_pid[manifest.root_pid] if manifest.root_pid is not None else []
    roots = [
        index
        for index in root_candidates
        if manifest.root_binary in manifest.observed_binaries(processes[index])
    ]
    if len(roots) > 1:
        roots = [
            index
            for index in roots
            if manifest.bounds(processes[index])[0]
            <= start
            <= manifest.bounds(processes[index])[1]
        ]
    if root_candidates and len(roots) != 1:
        raise invalid(
            "root PID and executable do not identify a unique process observation"
        )

    owners: dict[int, int] = {}
    for index, step in enumerate(manifest.steps):
        if isinstance(step, Process):
            continue
        owners_in_scope = []
        for owner in by_pid[step.pid]:
            lo, hi = manifest.bounds(processes[owner])
            if (step.start_utc is None or lo <= utc(step.start_utc) <= hi) and (
                step.end_utc is None or lo <= utc(step.end_utc) <= hi
            ):
                owners_in_scope.append(owner)
        if len(owners_in_scope) != 1:
            raise invalid(
                f"steps/{index}: activity has no unique, consistent process observation"
            )
        owners[index] = owners_in_scope[0]

    any_connection = any(isinstance(step, Connection) for step in manifest.steps)
    if (
        manifest.connection_observed is not None
        and manifest.connection_observed != any_connection
    ):
        raise invalid("connection_observed conflicts with the connection steps")
    linked = set()
    for index, attempt in enumerate(manifest.attempts):
        lo, hi = manifest.bounds(attempt)
        if not start <= lo <= hi <= end:
            raise invalid(f"attempts/{index}: time bounds outside the run or reversed")
        step = attempt.connection_step
        if step is None:
            continue
        if (
            attempt.outcome != "established"
            or step in linked
            or step not in owners
            or not isinstance(manifest.steps[step], Connection)
        ):
            raise invalid(f"attempts/{index}: invalid observed connection reference")
        connection = manifest.steps[step]
        observed_lo, observed_hi = manifest.bounds(connection)
        if connection.pid != attempt.pid or not lo <= observed_lo <= observed_hi <= hi:
            raise invalid(f"attempts/{index}: connection disagrees on PID or time")
        linked.add(step)
    run = Run(source, manifest, processes, owners, roots[0] if roots else None)
    parents = {
        child: matches[0]
        for child in processes
        if len(matches := run.parent_observations(child)) == 1
    }
    for child, ancestor in parents.items():
        visited = {child}
        while ancestor in parents:
            if ancestor in visited:
                raise invalid(f"steps/{ancestor}: cyclic parent observations")
            visited.add(ancestor)
            ancestor = parents[ancestor]
    return run


def load_runs(paths: list[Path]) -> list[Run]:
    runs = []
    keys = set()
    for path in paths:
        raw, source = read_json(path)
        try:
            manifest = Manifest.model_validate(raw)
        except ValidationError as exc:
            raise InputError(
                f"INVALID_MANIFEST: {path.name}, validation failed at {first_error_location(exc)}"
            ) from None
        key = (manifest.endpoint_id, manifest.start_utc, manifest.end_utc)
        if key in keys:
            raise InputError(
                f"INVALID_MANIFEST: {path.name}, duplicate endpoint and run bounds"
            )
        keys.add(key)
        runs.append(validate_run(manifest, source))
    return runs
