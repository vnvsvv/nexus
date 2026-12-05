"""Server-side checks on incoming documents, run after contract validation and before any write.

The contract (JSON Schema + nexus_contracts models) accepts some payloads that the server must
still refuse, because storing them would either fail in PostgreSQL (500) or keep bad evidence:
- timestamps that are not strict UTC (`YYYY-MM-DDTHH:MM:SS[.ffffff]Z`), anywhere in the document;
- NUL characters, lone UTF-16 surrogates (the JSON escape \\ud800) and non-finite numbers (NaN, Infinity,
  1e999): Python's json accepts them, PostgreSQL text/JSONB does not;
- ids longer than MAX_ID_LEN;
- incident_version outside PostgreSQL `integer`;
- connection IPs that are not plain IPv4/IPv6 addresses, and duplicate connection_ids;
- an `endpoint_id` anywhere in the document that is not the incident's endpoint, and a
  process_instance_id outside its namespace (`<endpoint_id>:...`, docs/02-CORRELATION.md section 1).

Every problem is reported as a path plus a reason. Values are never echoed back.
"""

from __future__ import annotations

import ipaddress
import math
import re
from datetime import datetime
from typing import Any

MAX_ID_LEN = 256
MAX_INT4 = 2**31 - 1
UTC_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


def is_utc_timestamp(value: str) -> bool:
    if not UTC_TS.match(value):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _is_id_key(key: str) -> bool:
    return key.endswith(("_id", "_ids"))


def _utf8(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogate such as "\\ud800"
        return False
    return True


def _walk(
    node: Any, path: str, key: str, errors: list[str], endpoint_id: str | None
) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            name = str(k)
            if not _utf8(name):
                errors.append(f"{path or '<root>'}: key is not valid UTF-8 text")
                name = "<invalid key>"  # the path itself must stay encodable
            elif "\x00" in name:
                errors.append(f"{path or '<root>'}: key contains a NUL character")
                name = "<invalid key>"
            _walk(v, f"{path}/{name}" if path else name, name, errors, endpoint_id)
        return
    if isinstance(node, list):
        for i, v in enumerate(node):
            _walk(v, f"{path}/{i}", key, errors, endpoint_id)
        return
    where = path or "<root>"
    if isinstance(node, float) and not math.isfinite(node):
        errors.append(f"{where}: must be a finite number")
        return
    if not isinstance(node, str):
        return
    if not _utf8(node):
        errors.append(f"{where}: is not valid UTF-8 text")
        return
    if "\x00" in node:
        errors.append(f"{where}: contains a NUL character")
    if key.endswith("_utc") and not is_utc_timestamp(node):
        errors.append(f"{where}: must be a UTC timestamp YYYY-MM-DDTHH:MM:SS[.fff]Z")
    if _is_id_key(key) and len(node) > MAX_ID_LEN:
        errors.append(f"{where}: longer than {MAX_ID_LEN} characters")
    if key == "endpoint_id" and endpoint_id is not None and node != endpoint_id:
        errors.append(f"{where}: does not match the incident's endpoint_id")


def _plain_ip(value: str) -> bool:
    if "%" in value:  # scoped IPv6 (fe80::1%eth0) cannot be stored in INET
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def check_document(doc: dict[str, Any], endpoint_id: str | None = None) -> list[str]:
    """Generic checks (timestamps, NUL, id length, endpoint_id consistency) on any document."""
    errors: list[str] = []
    _walk(doc, "", "", errors, endpoint_id)
    return errors


def check_incident(doc: dict[str, Any]) -> list[str]:
    """All server-side checks for an incident that already passed contract validation."""
    errors = check_document(doc, doc.get("endpoint_id"))
    version = doc.get("incident_version")
    if isinstance(version, int) and version > MAX_INT4:
        errors.append(f"incident_version: must be at most {MAX_INT4}")
    seen: set[str] = set()
    for i, conn in enumerate(doc.get("connections") or []):
        for field in ("src_ip", "dst_ip"):
            value = conn.get(field)
            if isinstance(value, str) and not _plain_ip(value):
                errors.append(
                    f"connections/{i}/{field}: must be a plain IPv4 or IPv6 address"
                )
        cid = conn.get("connection_id")
        if cid in seen:
            errors.append(
                f"connections/{i}/connection_id: duplicate within the incident"
            )
        seen.add(cid)
    errors.extend(_process_id_namespace(doc))
    return errors


def _process_id_namespace(doc: dict[str, Any]) -> list[str]:
    """Every process id the endpoint reports must be in its own namespace (review N4).

    Checked: root_process_instance_id, process_nodes[].process_instance_id and
    parent_process_instance_id, evidence[].event.process_instance_id and
    parent_process_instance_id, connections[].process_instance_id. Free-form fields
    (relationships[].to, related_incident_ids, event attributes) are left alone.
    """
    endpoint_id = doc.get("endpoint_id")
    if not isinstance(endpoint_id, str):
        return []
    prefix = f"{endpoint_id}:"
    found: list[tuple[str, Any]] = [
        ("root_process_instance_id", doc.get("root_process_instance_id"))
    ]
    for i, node in enumerate(doc.get("process_nodes") or []):
        for f in ("process_instance_id", "parent_process_instance_id"):
            found.append((f"process_nodes/{i}/{f}", node.get(f)))
    for i, item in enumerate(doc.get("evidence") or []):
        event = item.get("event") or {}
        for f in ("process_instance_id", "parent_process_instance_id"):
            found.append((f"evidence/{i}/event/{f}", event.get(f)))
    for i, conn in enumerate(doc.get("connections") or []):
        found.append(
            (f"connections/{i}/process_instance_id", conn.get("process_instance_id"))
        )
    return [
        f"{path}: must start with '<endpoint_id>:'"
        for path, value in found
        if isinstance(value, str) and not value.startswith(prefix)
    ]
