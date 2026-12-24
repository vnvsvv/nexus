"""Read-only G2 measurement from gateway JSON and independent training counters."""

import argparse
import json
import os
import re
import ssl
import sys
from datetime import datetime, timedelta
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path

from nexus_ml.features import FEATURE_ORDER, from_dataset_row, validated_vector

from nexus_contracts import FlowRecord, validate_against_schema
from tools.feature_parity import compare_vector


def read(path: str) -> dict | list:
    if path == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if "T" not in value or dt.utcoffset() != timedelta(0):
        raise ValueError("expected UTC timestamp with Z or +00:00")
    return dt


def rows(data: list) -> list[dict]:
    if not isinstance(data, list) or any(not isinstance(x, dict) for x in data):
        raise ValueError("expected a JSON array of objects")
    return data


def record(data: dict) -> FlowRecord:
    if not isinstance(data, dict):
        raise ValueError("expected one FlowRecord object")
    problems = validate_against_schema("flow_record", data)
    if problems:
        raise ValueError(problems[0])
    validated_vector(data["features"])
    flow = FlowRecord.model_validate(data)
    if utc(flow.last_seen_utc) < utc(flow.first_seen_utc):
        raise ValueError("reversed flow timestamps")
    if (flow.protocol, flow.dst_port) != (
        flow.features.protocol,
        flow.features.l4_dst_port,
    ):
        raise ValueError("flow header conflicts with features")
    return flow


def parity(data: dict, row: dict) -> dict:
    flow = record(data)
    if not isinstance(row, dict):
        raise ValueError("expected a single independent dataset row")
    if flow.scope != "routed" or flow.duplicate_of is not None:
        raise ValueError("select a routed primary flow")
    src = (flow.src_ip, flow.src_port)
    dst = (flow.dst_ip, flow.dst_port)
    source = (row["IPV4_SRC_ADDR"], row["L4_SRC_PORT"])
    target = (row["IPV4_DST_ADDR"], row["L4_DST_PORT"])
    if flow.protocol == row["PROTOCOL"] and (src, dst) == (target, source):
        raise ValueError("reversed flow direction")
    if (src, dst, flow.protocol) != (source, target, row["PROTOCOL"]):
        raise ValueError("different flow tuple")
    delta = utc(row["FIRST_SEEN_UTC"]) - utc(flow.first_seen_utc)
    delta_ms = delta / timedelta(milliseconds=1)
    if abs(delta) > timedelta(milliseconds=1):
        raise ValueError(
            f"different segment start: reference minus gateway {delta_ms:g} ms (limit 1 ms)"
        )
    expected = from_dataset_row(row)
    actual = [data["features"][name] for name in FEATURE_ORDER]
    differences = [
        message.replace("fixture ", "training ")
        for message in compare_vector(actual, expected, "gateway")
    ]
    return {
        "flow_id": flow.flow_id,
        "start_delta_ms": delta_ms,
        "matched": len(FEATURE_ORDER) - len(differences),
        "names": list(FEATURE_ORDER),
        "gateway": actual,
        "training": expected,
        "differences": differences,
    }


def scenario(name: str, data: list) -> dict:
    report = read(str(Path(__file__).parent / "reports" / "ids-rf-001.json"))
    threshold = report["threshold"]
    seen = set()
    eligible_ids, excluded_ids, flagged_ids = [], [], []
    for item in rows(data):
        flow = record(item)
        if flow.flow_id in seen:
            raise ValueError("duplicate flow_id")
        seen.add(flow.flow_id)
        if flow.scope != "routed" or flow.duplicate_of is not None:
            excluded_ids.append(flow.flow_id)
            continue
        ml = flow.ml
        if (
            ml is None
            or ml.model_version != "ids-rf-001"
            or ml.threshold != threshold
            or (ml.score >= threshold) != (ml.label == "suspicious")
        ):
            raise ValueError("missing, inconsistent or non-baseline prediction")
        eligible_ids.append(flow.flow_id)
        if ml.label == "suspicious":
            flagged_ids.append(flow.flow_id)
    count, flagged = len(eligible_ids), len(flagged_ids)
    if not count:
        raise ValueError("no eligible scenario flows")
    return {
        "scenario": name,
        "model": "ids-rf-001",
        "threshold": threshold,
        "eligible": count,
        "excluded": len(excluded_ids),
        "eligible_flow_ids": eligible_ids,
        "excluded_flow_ids": excluded_ids,
        "flagged_flow_ids": flagged_ids,
        "flagged": flagged,
        "fraction": flagged / count,
    }


# A final action in the noise generator can finish just after the planned hour.
NOISE_OVERRUN_SECONDS = 15


def noise(start: str, end: str, data: list) -> dict:
    lo, hi = utc(start), utc(end)
    seconds = (hi - lo).total_seconds()
    if not 1800 <= seconds <= 3600 + NOISE_OVERRUN_SECONDS:
        raise ValueError(
            f"supply a 30 to 60 minute benign window (up to {NOISE_OVERRUN_SECONDS} s overrun)"
        )
    seen = {}
    for alert in rows(data):
        key = alert["alert_id"]
        when = utc(alert["created_utc"])
        if (
            not isinstance(key, str)
            or not key.strip()
            or seen.setdefault(key, when) != when
        ):
            raise ValueError("missing or conflicting alert identity")
    count = sum(lo <= when < hi for when in seen.values())
    return {
        "start": start,
        "end": end,
        "seconds": seconds,
        "alerts": count,
        "alerts_per_hour": count * 3600 / seconds,
    }


def noise_run(manifest: dict, alerts: list, incidents: list) -> dict:
    """Use one noise.ps1 window for gateway alerts and the named endpoint."""
    if not isinstance(manifest, dict) or manifest.get("scenario") != "NOISE":
        raise ValueError("expected a NOISE manifest")
    endpoint = manifest["endpoint_id"]
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("missing endpoint_id")
    result = noise(manifest["start_utc"], manifest["end_utc"], alerts)
    lo, hi = utc(result["start"]), utc(result["end"])
    seen = {}
    for item in rows(incidents):
        if item["endpoint_id"] != endpoint:
            continue
        key = item["incident_id"]
        when = utc(item["detected_at_utc"])
        if (
            not isinstance(key, str)
            or not key.strip()
            or seen.setdefault(key, when) != when
        ):
            raise ValueError("missing or conflicting incident identity")
    count = sum(lo <= when < hi for when in seen.values())
    return {
        **result,
        "endpoint_id": endpoint,
        "endpoint_incidents": count,
        "endpoint_incidents_per_hour": count * 3600 / result["seconds"],
    }


def live(flow_id: str, ca_file: str | None = None) -> dict:
    """Use loopback or the fixed TLS lab gateway. No proxies, redirects or token in command arguments."""
    if not re.fullmatch(r"gw:flow-[0-9A-Za-z-]+", flow_id):
        raise ValueError("invalid flow_id")
    token = os.environ.get("NEXUS_DASHBOARD_TOKEN", "")
    if not token or not re.fullmatch(r"[!-~]+", token):
        raise ValueError("missing or invalid gateway script token")
    if ca_file is not None:
        context = ssl.create_default_context(cafile=ca_file)
        client = HTTPSConnection("192.168.10.1", 8443, timeout=10, context=context)
    else:
        client = HTTPConnection("127.0.0.1", 8000, timeout=10)
    try:
        client.request(
            "GET",
            f"/api/v1/network/flows/{flow_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        response = client.getresponse()
        if response.status != 200:
            raise ValueError(f"gateway returned HTTP {response.status}")
        data = json.load(response)
        if not isinstance(data, dict) or data.get("flow_id") != flow_id:
            raise ValueError("gateway returned the wrong flow")
        return data
    finally:
        client.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    p = commands.add_parser(
        "parity", help="one gateway FlowRecord and independent counters"
    )
    p.add_argument("flow")
    p.add_argument("row")
    p.add_argument(
        "--live", action="store_true", help="flow is an ID on the local gateway"
    )
    p.add_argument(
        "--ca-file", help="use verified HTTPS on 192.168.10.1:8443 with --live"
    )
    p = commands.add_parser(
        "pcap-row", help="one isolated IPv4 TCP capture to UQ counters"
    )
    p.add_argument("capture")
    p = commands.add_parser(
        "noise-run", help="gateway and endpoint counts for a NOISE manifest"
    )
    p.add_argument("manifest")
    p.add_argument("alerts")
    p.add_argument("incidents")
    p = commands.add_parser("scenario", help="attributed FlowRecord array for one run")
    p.add_argument("name", choices=["L1", "N1"])
    p.add_argument("flows")
    p = commands.add_parser(
        "noise", help="complete network alert array for a benign UTC window"
    )
    p.add_argument("start")
    p.add_argument("end")
    p.add_argument("alerts")
    args = parser.parse_args()
    try:
        if args.mode == "pcap-row":
            from ml.pcap_row import pcap_row

            result = pcap_row(args.capture)
        elif args.mode == "noise-run":
            result = noise_run(
                read(args.manifest), read(args.alerts), read(args.incidents)
            )
        elif args.mode == "parity":
            if args.ca_file is not None and not args.live:
                parser.error("--ca-file requires --live")
            result = parity(
                live(args.flow, args.ca_file) if args.live else read(args.flow),
                read(args.row),
            )
        elif args.mode == "scenario":
            result = scenario(args.name, read(args.flows))
        else:
            result = noise(args.start, args.end, read(args.alerts))
        print(json.dumps(result, indent=2, allow_nan=False))
        return int(bool(result.get("differences")))
    except (
        KeyError,
        ValueError,
        TypeError,
        OverflowError,
        HTTPException,
        OSError,
    ) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
