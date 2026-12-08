"""NFStream flow capture, ML scoring and flow <-> connection linking (process: nexus-flows).

Roadmap: R6. One process per internal interface (no threads), nf-lite-1 features via nexus_ml.

For each expired flow (step V5a):
1. Link it to the gateway_connections row with the same tuple, either direction, whose
   [first_seen, last_seen or now] overlaps the flow's [first_seen, last_seen] +/- 2 s
   (docs/02-CORRELATION.md section 5.5). Several rows: the nearest first_seen wins.
2. Orient it by the initiator. NFStream's src is whoever sent the first packet it saw, which
   is the server when the capture starts mid-connection or a timeout splits a long flow.
   conntrack's original direction is the initiator, so when the linked row says the flow is
   reversed, the src2dst/dst2src attributes are swapped and the vector is rebuilt by nexus_ml.
   An unlinked flow keeps NFStream's direction (never guessed) and gateway_connection_id null.
3. Scope (contracts/flow-features.md): src is a gateway IP, or dst is a gateway IP with
   dst_port 8443, 123 or 53 -> gateway-internal: stored, not scored.
4. Score routed flows with the classifier loaded once at start-up (server.model), one flow at
   a time (TODO: batch when nexus_ml has predict_many).
5. Insert gateway_flows. flow_id comes from interface + oriented tuple + first-seen, with
   ON CONFLICT DO NOTHING, so replaying the same pcap never duplicates a row.
A flow whose features or record are invalid is counted and logged; the loop continues.

Limits (Anas's review of #30, to respect in V5b and later):
- Unlinked = direction not confirmed. A flow processed before its conntrack row exists, or
  for a connection the registry never saw, keeps NFStream's direction, is not re-linked
  later, and its scope can be wrong both ways (a gateway-originated connection seen
  host-first comes out routed; a host connection to a non-service gateway port seen
  gateway-first comes out gateway-internal). Alerts must not present it as established.
- A link is a heuristic candidate, not ground truth: nearest first_seen wins and a row left
  open after a lost DESTROY overlaps every later flow on that tuple. No response action may
  rest on the link alone.
- A flow whose lookup or insert fails (database down) is counted as failed and lost.
A failed model bundle stops the process at start-up (no fallback to DummyClassifier).

TODO (V5b): interface dedupe (duplicate_of), section 5.4 network_alerts, SSE.

Run:  python -m server.flows --interface ens-lin                 (needs CAP_NET_RAW)
Test: python -m server.flows --interface ens-lin --pcap file.pcap
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import time
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from nexus_ml.features import FEATURE_ORDER, from_nflow
from nfstream import NFPlugin, NFStreamer
from sqlalchemy import Engine, and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert

from nexus_contracts import FlowRecord, NfLite1, validate_against_schema
from server import db
from server.model import classifier_from_env
from server.registry import RegistrySettings, load_registry_settings

log = logging.getLogger("nexus.flows")

# contracts/flow-features.md, "NFStreamer settings on the gateway". accounting_mode=1 counts
# IP sizes, which is what the dataset's byte and packet-size columns use.
STREAMER_SETTINGS: dict[str, Any] = {
    "statistical_analysis": True,
    "splt_analysis": 0,
    "n_dissections": 20,
    "idle_timeout": 15,
    "active_timeout": 60,
    "accounting_mode": 1,
}
LINK_SLACK = timedelta(seconds=2)  # 02-CORRELATION.md section 5.5
GATEWAY_SERVICE_PORTS = frozenset({8443, 123, 53})  # flow-features.md, scope exclusions
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}  # gateway_connections.protocol is text
STATS_EVERY_SECONDS = 60.0
RESTART_DELAY_SECONDS = 2.0


class PacketSizeBins(NFPlugin):
    """Counts packets per IP-size bin to reproduce NUM_PKTS_* dataset columns.

    Copied from contracts/flow-features.md. A packet above 1514 bytes (for example a coalesced
    segment when the capture NIC has GRO/LRO on) falls into no bin.
    """

    BINS = (
        (0, 128, "b128"),
        (128, 256, "b256"),
        (256, 512, "b512"),
        (512, 1024, "b1024"),
        (1024, 1514, "b1514"),
    )

    def on_init(self, packet, flow):
        for _, _, name in self.BINS:
            setattr(flow.udps, name, 0)
        self.on_update(packet, flow)

    def on_update(self, packet, flow):
        size = packet.ip_size
        for low, high, name in self.BINS:
            if low < size <= high:
                setattr(flow.udps, name, getattr(flow.udps, name) + 1)
                break


def make_streamer(source: str) -> NFStreamer:
    """An NFStreamer with the contract settings, on an interface name or a pcap path."""
    return NFStreamer(source=source, udps=PacketSizeBins(), **STREAMER_SETTINGS)


def flow_features(flow: Any) -> NfLite1:
    """nf-lite-1 features of one expired NFStream flow (raises ValueError if invalid)."""
    return NfLite1(**dict(zip(FEATURE_ORDER, from_nflow(flow), strict=True)))


class Reversed:
    """An NFStream flow seen from the other side: src <-> dst and src2dst_* <-> dst2src_*.

    Everything bidirectional (total flags, size bins, longest/shortest/mean packet, whole-flow
    duration) is unchanged, so nexus_ml rebuilds the exact vector of the initiator's view.
    """

    _SWAP: ClassVar[dict[str, str]] = {
        "src_ip": "dst_ip",
        "dst_ip": "src_ip",
        "src_port": "dst_port",
        "dst_port": "src_port",
    }

    def __init__(self, flow: Any) -> None:
        self._flow = flow

    def __getattr__(self, name: str) -> Any:
        if name in self._SWAP:
            name = self._SWAP[name]
        elif name.startswith("src2dst_"):
            name = "dst2src_" + name[len("src2dst_") :]
        elif name.startswith("dst2src_"):
            name = "src2dst_" + name[len("dst2src_") :]
        return getattr(self._flow, name)


def _ms_utc(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, tz=UTC)


def find_connection(engine: Engine, flow: Any) -> Any | None:
    """The gateway_connections row for this flow (section 5.5), or None."""
    protocol = PROTOCOLS.get(flow.protocol)
    if protocol is None:
        return None
    g = db.gateway_connections
    first = _ms_utc(flow.bidirectional_first_seen_ms)
    last = _ms_utc(flow.bidirectional_last_seen_ms)
    forward = and_(
        g.c.orig_src_ip == flow.src_ip,
        g.c.orig_src_port == flow.src_port,
        g.c.orig_dst_ip == flow.dst_ip,
        g.c.orig_dst_port == flow.dst_port,
    )
    reverse = and_(
        g.c.orig_src_ip == flow.dst_ip,
        g.c.orig_src_port == flow.dst_port,
        g.c.orig_dst_ip == flow.src_ip,
        g.c.orig_dst_port == flow.src_port,
    )
    query = (
        select(g)
        .where(
            g.c.protocol == protocol,
            or_(forward, reverse),
            g.c.first_seen_utc <= last + LINK_SLACK,
            func.coalesce(g.c.last_seen_utc, func.now()) >= first - LINK_SLACK,
        )
        .order_by(
            func.abs(func.extract("epoch", g.c.first_seen_utc - first)),
            g.c.gateway_connection_id,  # exact tie: deterministic, not arbitrary
        )
        .limit(1)
    )
    with engine.connect() as c:
        return c.execute(query).first()


def is_reversed(flow: Any, conn: Any) -> bool:
    """True when conntrack says NFStream's src is the responder."""
    return (str(conn.orig_src_ip), conn.orig_src_port) == (
        flow.dst_ip,
        flow.dst_port,
    ) and (str(conn.orig_dst_ip), conn.orig_dst_port) == (flow.src_ip, flow.src_port)


def scope_of(flow: Any, s: RegistrySettings) -> str:
    if flow.src_ip in s.gateway_ips:
        return "gateway-internal"
    if flow.dst_ip in s.gateway_ips and flow.dst_port in GATEWAY_SERVICE_PORTS:
        return "gateway-internal"
    return "routed"


def flow_id(interface: str, flow: Any) -> str:
    """Stable id from what was captured, whatever the orientation.

    The two endpoints are sorted, so the same captured flow gets the same id whether it was
    stored as NFStream saw it (no conntrack row yet) or flipped to the initiator's view.
    """
    a, b = sorted([(flow.src_ip, flow.src_port), (flow.dst_ip, flow.dst_port)])
    key = (
        f"{interface}|{flow.protocol}|{a[0]}|{a[1]}|{b[0]}|{b[1]}|"
        f"{flow.bidirectional_first_seen_ms}"
    )
    return "gw:flow-" + hashlib.sha256(key.encode()).hexdigest()[:16]


def build_record(
    engine: Engine, nflow: Any, interface: str, classifier: Any, s: RegistrySettings
) -> FlowRecord:
    """FlowRecord for one expired flow: linked, oriented, scoped, scored, validated."""
    conn = find_connection(engine, nflow)
    flow = Reversed(nflow) if conn is not None and is_reversed(nflow, conn) else nflow
    features = flow_features(flow)
    scope = scope_of(flow, s)
    record = FlowRecord(
        flow_id=flow_id(interface, flow),
        gateway_connection_id=conn.gateway_connection_id if conn is not None else None,
        capture_interface=interface,
        protocol=flow.protocol,
        src_ip=flow.src_ip,
        src_port=flow.src_port,
        dst_ip=flow.dst_ip,
        dst_port=flow.dst_port,
        first_seen_utc=db.iso_utc(_ms_utc(flow.bidirectional_first_seen_ms)),
        last_seen_utc=db.iso_utc(_ms_utc(flow.bidirectional_last_seen_ms)),
        application_name=flow.application_name or None,
        features=features,
        ml=classifier.predict(features) if scope == "routed" else None,
        scope=scope,
    )
    errors = validate_against_schema(
        "flow_record", record.model_dump(mode="json", exclude_none=True)
    )
    if errors:
        raise ValueError(f"flow record fails flow_record.schema.json: {errors[:3]}")
    return record


def insert_flow(engine: Engine, record: FlowRecord) -> bool:
    """Insert one flow. Returns False when the flow_id is already stored (replay)."""
    row: dict[str, Any] = {
        "flow_id": record.flow_id,
        "gateway_connection_id": record.gateway_connection_id,
        "capture_interface": record.capture_interface,
        "protocol": record.protocol,
        "src_ip": record.src_ip,
        "src_port": record.src_port,
        "dst_ip": record.dst_ip,
        "dst_port": record.dst_port,
        "first_seen_utc": db.parse_utc(record.first_seen_utc),
        "last_seen_utc": db.parse_utc(record.last_seen_utc),
        "features": record.features.model_dump(mode="json"),
        "feature_version": record.feature_version,
        "application_name": record.application_name,
        "scope": record.scope,
    }
    if record.ml is not None:
        row |= {
            "ml_label": record.ml.label,
            "ml_score": record.ml.score,
            "ml_threshold": record.ml.threshold,
            "ml_predicted_utc": db.parse_utc(record.ml.predicted_at_utc),
            "model_version": record.ml.model_version,
        }
    with engine.begin() as c:
        inserted = c.execute(
            insert(db.gateway_flows)
            .values(**row)
            .on_conflict_do_nothing(index_elements=["flow_id"])
            .returning(db.gateway_flows.c.flow_id)
        ).scalar_one_or_none()
    return inserted is not None


def process_flows(
    engine: Engine,
    flows: Iterable[Any],
    interface: str,
    classifier: Any,
    s: RegistrySettings,
    stats: Counter | None = None,
) -> Counter:
    """Store every expired flow. One bad flow never stops the loop."""
    stats = Counter() if stats is None else stats
    last_report = time.monotonic()
    for nflow in flows:
        stats["seen"] += 1
        try:
            record = build_record(engine, nflow, interface, classifier, s)
            if not insert_flow(engine, record):
                stats["duplicate"] += 1
            else:
                stats["stored"] += 1
                stats["linked" if record.gateway_connection_id else "unlinked"] += 1
                if record.ml is not None:
                    stats[record.ml.label] += 1
        except ValueError:
            stats["invalid"] += 1
            log.warning(
                "invalid flow skipped", exc_info=True, extra={"fields": _tag(nflow)}
            )
        except Exception:
            stats["failed"] += 1
            log.exception("flow failed", extra={"fields": _tag(nflow)})
        if time.monotonic() - last_report >= STATS_EVERY_SECONDS:
            log.info("flow counters", extra={"fields": dict(stats)})
            last_report = time.monotonic()
    return stats


def _tag(flow: Any) -> dict[str, Any]:
    keys = ("protocol", "src_ip", "src_port", "dst_ip", "dst_port")
    return {k: getattr(flow, k, None) for k in keys}


def main(argv: list[str] | None = None) -> None:
    from server.config import setup_logging

    p = argparse.ArgumentParser(prog="python -m server.flows")
    p.add_argument("--interface", required=True, help="capture interface, e.g. ens-lin")
    p.add_argument("--pcap", help="read flows from this pcap instead of the interface")
    args = p.parse_args(argv)
    setup_logging()
    classifier = (
        classifier_from_env()
    )  # raises on a bad bundle: the process must not start
    engine = db.get_engine()
    s = load_registry_settings()
    if args.pcap:
        stats = process_flows(
            engine, make_streamer(args.pcap), args.interface, classifier, s
        )
        log.info("pcap replayed", extra={"fields": dict(stats)})
        return
    stats: Counter = Counter()
    while True:  # NFStreamer ends only on an error (interface gone); restart it
        try:
            process_flows(
                engine,
                make_streamer(args.interface),
                args.interface,
                classifier,
                s,
                stats,
            )
            log.warning("capture ended", extra={"fields": dict(stats)})
        except Exception:
            log.exception("capture failed", extra={"fields": dict(stats)})
        time.sleep(RESTART_DELAY_SECONDS)


if __name__ == "__main__":
    main()
