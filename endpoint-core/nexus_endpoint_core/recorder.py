"""Suppression-record helpers for the optional lab recorder (no I/O, no state).

The incident builder keeps ``SuppressionOccurrence`` objects (see ``incident.py``); a separate lab writer turns them into
JSON Lines. This module holds the parts both sides must agree on exactly:

* ``canonical_bytes`` / ``event_digest``: the canonical form and SHA-256 of a ``HostEvent`` as it is published
  (``evidence[].event``). It is deliberately NOT the incident builder's ``_canonical``, which does not refuse non-finite
  numbers: here ``NaN`` and ``Infinity`` raise, and so does text that is not valid Unicode (a lone surrogate).
* ``occurrence_identity``: the structured, full-length SHA-256 identity of one detection.
* ``producer_metadata`` and ``occurrence_to_record``: the record dictionary of interface revision 3 (the lab writer adds
  the closing summary line and owns all file I/O).

Golden vectors for the digest live in ``tests/data/recorder_golden_vectors.json`` (shared with the M7 reader).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from importlib import metadata
from typing import Any

RECORD_FORMAT_VERSION = "1.0"
MAX_RECORD_TEXT = 1024        # characters of any identifier a record retains; a longer value is never truncated, the record is not kept
_SHA256 = re.compile(r"[0-9a-f]{64}")
_GIT_SHA = re.compile(r"[0-9a-f]{40}")

__all__ = ["RECORD_FORMAT_VERSION", "MAX_RECORD_TEXT", "RecorderError", "normalize_event", "canonical_text",
           "canonical_bytes", "digest_of", "event_digest", "digest_matches", "occurrence_identity", "producer_metadata",
           "occurrence_to_record"]


class RecorderError(ValueError):
    """A value that cannot be recorded faithfully (non-finite number, invalid Unicode, over-long identifier)."""


def normalize_event(event: Any) -> Any:
    """The published representation of a HostEvent: ``model_dump(mode="json", by_alias=True, exclude_none=True)``.
    A mapping (an already normalized event, for example from a golden vector) is returned unchanged."""
    if isinstance(event, Mapping):
        return event
    return event.model_dump(mode="json", by_alias=True, exclude_none=True)


def canonical_text(obj: Any) -> str:
    """Keys sorted at every level, no whitespace, no ASCII escaping, finite numbers only; numbers as Python writes them."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (ValueError, TypeError) as exc:      # NaN / Infinity / not JSON
        raise RecorderError(f"not canonically serializable: {exc}") from exc


def canonical_bytes(obj: Any) -> bytes:
    """Strict UTF-8 of ``canonical_text``: a lone surrogate raises ``RecorderError``."""
    try:
        return canonical_text(obj).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RecorderError(f"not valid Unicode text: {exc}") from exc


def digest_of(obj: Any) -> str:
    """Full lowercase SHA-256 (64 hex) of the canonical bytes of an already normalized JSON value."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def event_digest(event: Any) -> str:
    """Digest of a HostEvent (or of its normalized mapping)."""
    return digest_of(normalize_event(event))


def digest_matches(event: Any, digest: str) -> bool:
    """True only for a well-formed digest equal to the event's own; an unhashable event never matches."""
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        return False
    try:
        return event_digest(event) == digest
    except RecorderError:
        return False


def check_text(name: str, value: Any) -> str:
    """An identifier a record retains: a string of at most ``MAX_RECORD_TEXT`` characters that encodes as UTF-8."""
    if not isinstance(value, str):
        raise RecorderError(f"{name} is not a string")
    if len(value) > MAX_RECORD_TEXT:
        raise RecorderError(f"{name} has {len(value)} characters (limit {MAX_RECORD_TEXT}); it is not truncated")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RecorderError(f"{name} is not valid Unicode text") from exc
    return value


def occurrence_identity(*, endpoint_id: str, rule_id: str, rule_version: str, root_process_instance_id: str,
                        counting_process_instance_id: str | None, trigger_event_id: str, matched_at_utc: str,
                        bindings: Mapping[str, str]) -> str:
    """SHA-256 (64 hex) of the canonical JSON of the structured fields. No value can forge a delimiter; event content is
    not part of the identity (it is carried by the digests)."""
    return digest_of({"endpoint_id": endpoint_id, "rule_id": rule_id, "rule_version": rule_version,
                      "root_process_instance_id": root_process_instance_id,
                      "counting_process_instance_id": counting_process_instance_id, "trigger_event_id": trigger_event_id,
                      "matched_at_utc": matched_at_utc, "bindings": dict(bindings)})


def producer_metadata(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """``{"package", "version", "git_sha"}``. The version is the installed distribution's; ``git_sha`` is the 40-hex value
    of ``NEXUS_GIT_SHA`` when set and well-formed. Anything unknown is the string ``"unknown"``, never a guess."""
    env = os.environ if environ is None else environ
    try:
        version = metadata.version("nexus-endpoint-core")
    except metadata.PackageNotFoundError:
        version = "unknown"
    sha = (env.get("NEXUS_GIT_SHA") or "").strip().lower()
    return {"package": "nexus_endpoint_core", "version": version, "git_sha": sha if _GIT_SHA.fullmatch(sha) else "unknown"}


def occurrence_to_record(occurrence: Any, producer: Mapping[str, str]) -> dict[str, Any]:
    """The record dictionary of one drained ``SuppressionOccurrence`` (interface revision 3). Every key is always
    present; absent values are ``null``. Digest-only: no ``event`` member is written."""
    bound: dict[str, dict[str, str]] = {}
    for step, event_id, sha in occurrence.bound_events:
        if not _SHA256.fullmatch(sha):
            raise RecorderError("a bound-event digest is not 64 lowercase hex characters")
        bound[step] = {"event_id": event_id, "event_sha256": sha}
    return {
        "record_format_version": RECORD_FORMAT_VERSION,
        "occurrence_id": occurrence.occurrence_id,
        "producer": dict(producer),
        "endpoint_id": occurrence.endpoint_id,
        "os": occurrence.os,
        "rule_id": occurrence.rule_id,
        "rule_version": occurrence.rule_version,
        "root_process_instance_id": occurrence.root_process_instance_id,
        "counting_process_instance_id": occurrence.counting_process_instance_id,
        "trigger_event_id": occurrence.trigger_event_id,
        "matched_at_utc": occurrence.matched_at,
        "bindings": dict(occurrence.bindings),
        "bound_events": bound,
        "disposition": occurrence.disposition,
        "reason": occurrence.reason,
        "incident_id": occurrence.incident_id,
        "incident_version": occurrence.incident_version,
        "evidence": occurrence.evidence,
        "already_represented": occurrence.already_represented,
    }
