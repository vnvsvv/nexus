"""Tests for server/flows.py: NFStream -> nf-lite-1 parity (V2) and the flows process (V5a).

scapy writes a pcap with a known initiator and IP sizes on every packet-size bin edge, NFStream
reads it offline with the contract settings, and the features must equal a hand-computed
vector, and the dataset path (from_dataset_row) on the same flow written as a UQ NetFlow row.
The V5a tests run the process loop on such pcaps against PostgreSQL (skipped without a test DB).
"""

from __future__ import annotations

import math
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import requires_db
from nexus_ml.features import FEATURE_ORDER, from_dataset_row
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from nexus_contracts import MLPrediction, NfLite1, utc_now_iso
from server import db
from server import flows as flows_mod
from server.flows import flow_features, make_streamer, process_flows
from server.model import ModelBundleError
from server.registry import load_registry_settings

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
T0 = 1_700_000_000

MID_FLOW = [("s", "PA", 1514), ("c", "A", 52), ("s", "PA", 600), ("c", "FA", 52)]
# Server first, and unequal per direction (server 4 packets over 50 ms, client 2 over
# 20 ms), so a missed swap of any directional feature changes the result.
MID_FLOW_UNEVEN = [
    ("s", "PA", 1514),
    ("c", "A", 52),
    ("s", "PA", 600),
    ("c", "A", 52),
    ("s", "PA", 700),
    ("s", "PA", 800),
]

# (sender, TCP flags, IP size). Packet i is sent at T0 + 10 ms * i.
EXCHANGE = [
    ("c", "S", 60),
    ("s", "SA", 60),
    ("c", "A", 128),  # top of bin (0,128]
    ("c", "PA", 129),  # bottom of bin (128,256]
    ("s", "PA", 256),
    ("s", "PA", 257),
    ("c", "PA", 512),
    ("s", "PA", 513),
    ("s", "PA", 1024),
    ("s", "PA", 1025),
    ("s", "PA", 1514),  # top of the last bin
    ("s", "A", 1600),  # above 1514: counted in no bin, still the longest packet
    ("c", "FA", 52),
    ("s", "R", 40),
]

# The same flow by hand: client = src = IN, server = dst = OUT.
# IN: packets 0,2,3,6,12 -> 60+128+129+512+52 = 881 bytes, first..last = 0..120 ms.
# OUT: packets 1,4,5,7,8,9,10,11,13 -> 6289 bytes, 10..130 ms. Whole flow 0..130 ms.
EXPECTED_ROW = {
    "PROTOCOL": 6,
    "L4_DST_PORT": 80,
    "IN_BYTES": 881,
    "OUT_BYTES": 6289,
    "IN_PKTS": 5,
    "OUT_PKTS": 9,
    "FLOW_DURATION_MILLISECONDS": 130,
    "DURATION_IN": 120,
    "DURATION_OUT": 120,
    "TCP_FLAGS": 31,  # FIN|SYN|RST|PSH|ACK
    "CLIENT_TCP_FLAGS": 27,  # FIN|SYN|PSH|ACK
    "SERVER_TCP_FLAGS": 30,  # SYN|RST|PSH|ACK
    "LONGEST_FLOW_PKT": 1600,
    "SHORTEST_FLOW_PKT": 40,
    "NUM_PKTS_UP_TO_128_BYTES": 5,  # 60, 60, 128, 52, 40
    "NUM_PKTS_128_TO_256_BYTES": 2,  # 129, 256
    "NUM_PKTS_256_TO_512_BYTES": 2,  # 257, 512
    "NUM_PKTS_512_TO_1024_BYTES": 2,  # 513, 1024
    "NUM_PKTS_1024_TO_1514_BYTES": 2,  # 1025, 1514 (1600 in none: 13 of 14 binned)
}


def write_pcap(
    path: Path,
    exchange,
    *,
    client_port: int = 40000,
    server: str = SERVER,
    server_port: int = 80,
) -> Path:
    packets = []
    for i, (sender, flags, ip_size) in enumerate(exchange):
        src, dst, sport, dport = (
            (CLIENT, server, client_port, server_port)
            if sender == "c"
            else (server, CLIENT, server_port, client_port)
        )
        pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
        pkt = Ether() / (pkt / Raw(b"x" * (ip_size - len(pkt))))
        assert len(pkt[IP]) == ip_size
        pkt.time = T0 + i / 100
        packets.append(pkt)
    wrpcap(str(path), packets)
    return path


def only_flow(pcap: Path):
    flows = list(make_streamer(str(pcap)))
    assert len(flows) == 1
    return flows[0]


def test_bins_direction_and_flags_match_hand_computed_row(tmp_path):
    flow = only_flow(write_pcap(tmp_path / "known.pcap", EXCHANGE))
    assert (flow.src_ip, flow.dst_ip) == (CLIENT, SERVER)
    features = flow_features(flow)
    assert isinstance(features, NfLite1)
    got = features.model_dump()
    for name in FEATURE_ORDER:
        if name.upper() in EXPECTED_ROW:
            assert got[name] == EXPECTED_ROW[name.upper()], name
    assert got["flow_duration_ms"] == 130
    assert got["duration_in_ms"] == got["duration_out_ms"] == 120
    assert math.isclose(got["mean_pkt_size"], 7170 / 14, rel_tol=1e-12)
    assert math.isclose(got["src_to_dst_second_bytes"], 881 / 120 * 1000, rel_tol=1e-12)
    assert math.isclose(
        got["dst_to_src_avg_throughput"], 6289 * 8 / 130 * 1000, rel_tol=1e-12
    )


def test_live_path_equals_dataset_path_on_the_same_flow(tmp_path):
    """The parity rule of flow-features.md: ints exact, the 5 floats within 1e-12."""
    live = flow_features(only_flow(write_pcap(tmp_path / "known.pcap", EXCHANGE)))
    dataset = from_dataset_row(EXPECTED_ROW)  # rates recomputed, as in training
    for name, expected in zip(FEATURE_ORDER, dataset, strict=True):
        value = getattr(live, name)
        if isinstance(value, int):
            assert value == expected, name
        else:
            assert math.isclose(value, expected, rel_tol=1e-12, abs_tol=1e-12), name


def test_capture_started_mid_flow_reverses_direction(tmp_path):
    """Known limit: NFStream's src is whoever sent the first packet it saw.

    If nexus-flows starts while a connection is already open and the server speaks first,
    the flow comes out reversed (server as src, client port as l4_dst_port).
    """
    flow = only_flow(write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001))
    assert (flow.src_ip, flow.dst_ip) == (SERVER, CLIENT)
    features = flow_features(flow)
    assert features.l4_dst_port == 40001
    assert (features.in_bytes, features.out_bytes) == (2114, 104)


# ---------- V5a: the process loop, against PostgreSQL ----------
SETTINGS = load_registry_settings(
    {}
)  # lab defaults: gateway IPs 192.168.10.1, 192.168.20.1
T0_UTC = datetime.fromtimestamp(T0, tz=UTC)


class StubClassifier:
    """Records what it scored; every flow is suspicious."""

    def __init__(self) -> None:
        self.seen: list[NfLite1] = []

    def predict(self, features: NfLite1) -> MLPrediction:
        self.seen.append(features)
        return MLPrediction(
            label="suspicious",
            score=0.9,
            threshold=0.06,
            model_version="ids-stub-001",
            predicted_at_utc=utc_now_iso(),
        )


def add_connection(
    engine, client_port: int, *, first=T0_UTC, last=None, gid: str | None = None
) -> str:
    """A conntrack row with the client as initiator (orig direction)."""
    gid = gid or f"gw:conn-test{client_port}"
    with engine.begin() as c:
        c.execute(
            db.gateway_connections.insert().values(
                gateway_connection_id=gid,
                protocol="TCP",
                orig_src_ip=CLIENT,
                orig_src_port=client_port,
                orig_dst_ip=SERVER,
                orig_dst_port=80,
                first_seen_utc=first,
                last_seen_utc=last,
                state="new" if last is None else "closed",
            )
        )
    return gid


def stored(engine) -> list:
    with engine.connect() as c:
        return c.execute(db.gateway_flows.select()).all()


def run(engine, pcap: Path, classifier=None) -> Counter:
    classifier = classifier or StubClassifier()
    return process_flows(
        engine, make_streamer(str(pcap)), "ens-lin", classifier, SETTINGS
    )


@requires_db
def test_linked_flow_is_stored_scored_and_schema_valid(engine, tmp_path):
    gid = add_connection(engine, 40000)
    stats = run(engine, write_pcap(tmp_path / "known.pcap", EXCHANGE))
    assert stats == Counter(seen=1, stored=1, linked=1, suspicious=1)
    [row] = stored(engine)
    assert row.gateway_connection_id == gid
    assert (str(row.src_ip), row.src_port, str(row.dst_ip), row.dst_port) == (
        CLIENT,
        40000,
        SERVER,
        80,
    )
    assert row.scope == "routed" and row.capture_interface == "ens-lin"
    assert (row.ml_label, row.ml_score, row.model_version) == (
        "suspicious",
        0.9,
        "ids-stub-001",
    )
    assert row.features["in_bytes"] == 881 and row.features["out_bytes"] == 6289
    assert row.first_seen_utc == T0_UTC
    assert row.flow_id.startswith("gw:flow-")


@requires_db
def test_reversed_flow_is_oriented_by_conntrack(engine, tmp_path):
    """Server spoke first (capture started mid-connection, or a timeout split the flow)."""
    pcap = write_pcap(tmp_path / "mid.pcap", MID_FLOW_UNEVEN, client_port=40001)
    as_seen = flow_features(only_flow(pcap))
    assert as_seen.in_pkts != as_seen.out_pkts
    assert as_seen.duration_in_ms != as_seen.duration_out_ms
    add_connection(engine, 40001)
    clf = StubClassifier()
    stats = run(engine, pcap, clf)
    assert stats["linked"] == 1
    [row] = stored(engine)
    assert (str(row.src_ip), row.src_port, row.dst_port) == (CLIENT, 40001, 80)
    [scored] = clf.seen
    assert scored.model_dump() == row.features
    assert scored.l4_dst_port == 80
    # Directional features swap; whole-flow ones do not change.
    pairs = [
        ("in_bytes", "out_bytes"),
        ("in_pkts", "out_pkts"),
        ("duration_in_ms", "duration_out_ms"),
        ("client_tcp_flags", "server_tcp_flags"),
        ("src_to_dst_second_bytes", "dst_to_src_second_bytes"),
        ("src_to_dst_avg_throughput", "dst_to_src_avg_throughput"),
    ]
    for a, b in pairs:
        assert getattr(scored, a) == getattr(as_seen, b), a
        assert getattr(scored, b) == getattr(as_seen, a), b
    swapped = {name for pair in pairs for name in pair} | {"l4_dst_port"}
    for name in FEATURE_ORDER:
        if name not in swapped:
            assert getattr(scored, name) == getattr(as_seen, name), name


@requires_db
def test_reversed_flow_without_conntrack_row_is_not_guessed(engine, tmp_path):
    stats = run(engine, write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001))
    assert stats["unlinked"] == 1
    [row] = stored(engine)
    assert row.gateway_connection_id is None
    assert (str(row.src_ip), row.dst_port) == (SERVER, 40001)  # as NFStream saw it


@requires_db
def test_connection_outside_the_time_window_is_not_linked(engine, tmp_path):
    hour_ago = T0_UTC - timedelta(hours=1)
    add_connection(engine, 40000, first=hour_ago, last=hour_ago + timedelta(seconds=30))
    stats = run(engine, write_pcap(tmp_path / "known.pcap", EXCHANGE))
    assert stats["unlinked"] == 1
    assert stored(engine)[0].gateway_connection_id is None


# MID_FLOW spans T0 .. T0 + 30 ms; the link window is that span +/- 2 s, edges included.
FLOW_FIRST = T0_UTC
FLOW_LAST = T0_UTC + timedelta(milliseconds=30)
MS = timedelta(milliseconds=1)


@requires_db
@pytest.mark.parametrize(
    ("first", "last", "linked"),
    [
        # connection closed exactly 2 s before the flow started: linked
        (FLOW_FIRST - timedelta(seconds=3), FLOW_FIRST - timedelta(seconds=2), True),
        # ... 1 ms earlier: not linked
        (
            FLOW_FIRST - timedelta(seconds=3),
            FLOW_FIRST - timedelta(seconds=2) - MS,
            False,
        ),
        # connection started exactly 2 s after the flow ended: linked
        (FLOW_LAST + timedelta(seconds=2), None, True),
        # ... 1 ms later: not linked
        (FLOW_LAST + timedelta(seconds=2) + MS, None, False),
    ],
)
def test_link_window_edges(engine, tmp_path, first, last, linked):
    add_connection(engine, 40001, first=first, last=last)
    run(engine, write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001))
    [row] = stored(engine)
    assert (row.gateway_connection_id is not None) is linked


@requires_db
def test_nearest_candidate_wins_and_ties_are_deterministic(engine, tmp_path):
    pcap = write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001)
    near = add_connection(
        engine, 40001, first=FLOW_FIRST - timedelta(seconds=1), gid="gw:conn-near"
    )
    add_connection(
        engine, 40001, first=FLOW_FIRST - timedelta(seconds=2), gid="gw:conn-far"
    )
    run(engine, pcap)
    assert stored(engine)[0].gateway_connection_id == near


@requires_db
def test_exact_tie_picks_the_lowest_connection_id(engine, tmp_path):
    pcap = write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001)
    for gid in ("gw:conn-b", "gw:conn-a", "gw:conn-c"):
        add_connection(engine, 40001, first=FLOW_FIRST, gid=gid)
    run(engine, pcap)
    assert stored(engine)[0].gateway_connection_id == "gw:conn-a"


@requires_db
def test_gateway_internal_flow_is_stored_but_not_scored(engine, tmp_path):
    clf = StubClassifier()
    pcap = write_pcap(
        tmp_path / "dns.pcap", EXCHANGE[:4], server="192.168.10.1", server_port=53
    )
    stats = run(engine, pcap, clf)
    assert stats["stored"] == 1 and clf.seen == []
    [row] = stored(engine)
    assert row.scope == "gateway-internal"
    assert row.ml_label is None and row.ml_score is None


@requires_db
def test_replaying_the_same_pcap_stores_each_flow_once(engine, tmp_path):
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    assert run(engine, pcap)["stored"] == 1
    assert run(engine, pcap) == Counter(seen=1, duplicate=1)
    assert len(stored(engine)) == 1


@requires_db
def test_flow_id_does_not_depend_on_the_registry(engine, tmp_path):
    """Seen first unlinked (NFStream direction), then again once conntrack knows the
    connection (flipped): the same captured flow, so the same id and one row."""
    pcap = write_pcap(tmp_path / "mid.pcap", MID_FLOW, client_port=40001)
    assert run(engine, pcap)["unlinked"] == 1
    add_connection(engine, 40001)
    assert run(engine, pcap) == Counter(seen=1, duplicate=1)
    assert len(stored(engine)) == 1


@requires_db
def test_an_invalid_flow_is_counted_and_the_loop_continues(
    engine, tmp_path, monkeypatch
):
    first = only_flow(write_pcap(tmp_path / "a.pcap", EXCHANGE, client_port=40000))
    second = only_flow(write_pcap(tmp_path / "b.pcap", EXCHANGE, client_port=40002))
    real = flows_mod.flow_features
    calls = iter([ValueError("bad flow"), None])

    def flaky(flow):
        error = next(calls)
        if error:
            raise error
        return real(flow)

    monkeypatch.setattr(flows_mod, "flow_features", flaky)
    stats = process_flows(
        engine, [first, second], "ens-lin", StubClassifier(), SETTINGS
    )
    assert (stats["invalid"], stats["stored"]) == (1, 1)
    assert stored(engine)[0].src_port == 40002


def test_bad_model_bundle_stops_the_process_before_any_capture(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_MODEL_DIR", str(tmp_path / "missing"))
    monkeypatch.setenv("NEXUS_MODEL_SHA256", "0" * 64)
    monkeypatch.setattr(db, "get_engine", lambda *a: pytest.fail("engine created"))
    monkeypatch.setattr(
        flows_mod, "make_streamer", lambda *a: pytest.fail("capture started")
    )
    with pytest.raises(ModelBundleError):
        flows_mod.main(["--interface", "ens-lin"])
