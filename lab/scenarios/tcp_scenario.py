"""Shared socket and manifest observations for the two fixed Linux lab scenarios."""

import argparse
import json
import os
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from socket import AF_INET, SOCK_STREAM, socket
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from typing import Any

from nexus_eval.inputs import Manifest, validate_run

MAN_DIR = Path("/lab/manifests")
LAB_SOURCE = "192.168.10.10"
LAB_RECEIVER = "192.168.20.10"
PLANS = {
    "L2": ((9000, 9000, 9000), 5.0),
    "L3": (tuple(range(9100, 9130)), 0.2),
}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def read_executable() -> str | None:
    try:
        binary = os.readlink("/proc/self/exe")
    except OSError:
        return None
    return (
        binary if binary.startswith("/") and not binary.endswith(" (deleted)") else None
    )


def socket_side(conn: socket, side: str) -> dict[str, str | int]:
    try:
        ip, port = conn.getsockname() if side == "src" else conn.getpeername()
        address = IPv4Address(ip)
    except (OSError, ValueError):
        return {}
    fields: dict[str, str | int] = {}
    if not address.is_unspecified:
        fields[f"{side}_ip"] = str(address)
    if 0 < port <= 65535:
        fields[f"{side}_port"] = port
    return fields


def record_attempt(
    conn: socket,
    pid: int,
    port: int,
    steps: list[dict[str, Any]],
    attempts: list[dict[str, Any]],
) -> None:
    attempt: dict[str, Any] = {
        "pid": pid,
        "target": {"dst_ip": LAB_RECEIVER, "dst_port": port},
        "start_utc": now(),
        "outcome": "unknown",
    }
    try:
        conn.connect((LAB_RECEIVER, port))
    except ConnectionRefusedError:
        attempt["outcome"] = "refused"
    except TimeoutError:
        attempt["outcome"] = "timeout"
    except OSError:
        attempt["outcome"] = "error"
    else:
        attempt["outcome"] = "established"
    finally:
        attempt["end_utc"] = now()
        attempts.append(attempt)

    if attempt["outcome"] == "established":
        step = (
            {
                "kind": "connection",
                "pid": pid,
                "start_utc": attempt["start_utc"],
                "end_utc": attempt["end_utc"],
                "protocol": "TCP",
                "direction": "outbound",
                "observed_by": "socket",
            }
            | socket_side(conn, "src")
            | socket_side(conn, "dst")
        )
        index = len(steps)
        steps.append(step)
        attempt["connection_step"] = index


def save_manifest(document: dict[str, Any]) -> Path:
    manifest = Manifest.model_validate(document)
    validate_run(manifest, {"name": f"{manifest.scenario} manifest"})
    MAN_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = manifest.start_utc.replace(":", "")
    with NamedTemporaryFile(
        dir=MAN_DIR, prefix=".", delete=False, mode="w", encoding="utf-8"
    ) as output:
        temporary = Path(output.name)
        path = MAN_DIR / f"{manifest.scenario}-{timestamp}-{temporary.name[1:]}.json"
        try:
            json.dump(manifest.model_dump(exclude_none=True), output, indent=2)
            output.write("\n")
            output.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)
    return path


def run(scenario: str, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"NEXUS {scenario} fixed isolated-lab workload"
    )
    parser.add_argument(
        "--isolated-lab",
        required=True,
        action="store_true",
        help="confirm the fixed receiver and VM network are approved for this run",
    )
    parser.parse_args(argv)
    ports, interval = PLANS[scenario]
    pid = os.getpid()
    start = now()
    process = {
        "kind": "process",
        "pid": pid,
        "parent_pid": os.getppid(),
        "observed_at_utc": now(),
        "binary": read_executable(),
    }
    steps: list[dict[str, Any]] = [process]
    attempts: list[dict[str, Any]] = []
    document = {
        "scenario": scenario,
        "endpoint_id": os.environ.get("NEXUS_ENDPOINT_ID", "linux-vm-01"),
        "start_utc": start,
        "end_utc": now(),
        "planned_targets": [
            {"dst_ip": LAB_RECEIVER, "dst_port": port} for port in dict.fromkeys(ports)
        ],
        "steps": steps,
        "attempts": attempts,
    }
    # Reject invalid configuration before opening a socket.
    Manifest.model_validate(document)
    status = 0
    try:
        for index, port in enumerate(ports):
            started = monotonic()
            with socket(AF_INET, SOCK_STREAM) as conn:
                conn.settimeout(0.5)
                conn.bind((LAB_SOURCE, 0))
                record_attempt(conn, pid, port, steps, attempts)
            if index + 1 < len(ports):
                sleep(max(0.0, interval - (monotonic() - started)))
    except KeyboardInterrupt:
        status = 130
    except OSError:
        # A socket setup failure stops the run. It is not a connect attempt.
        status = 1
    document["end_utc"] = now()
    path = save_manifest(document)
    print(json.dumps({"manifest": str(path), "exit_code": status}))
    return status
