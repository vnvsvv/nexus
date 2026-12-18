"""Tests for server/flows.py: NFStream -> nf-lite-1 parity (V2) and the flows process (V5a).

scapy writes a pcap with a known initiator and IP sizes on every packet-size bin edge, NFStream
reads it offline with the contract settings, and the features must equal a hand-computed
vector, and the dataset path (from_dataset_row) on the same flow written as a UQ NetFlow row.
The V5a/V5b tests run the process loop on such pcaps against PostgreSQL (skipped without a test DB).
"""

from __future__ import annotations

import math
import threading
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import listening, requires_db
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
    start: float = T0,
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
        pkt.time = start + i / 100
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
    """Records what it scored; every flow gets `label` (suspicious by default)."""

    def __init__(self, label: str = "suspicious") -> None:
        self.label = label
        self.seen: list[NfLite1] = []

    def predict(self, features: NfLite1) -> MLPrediction:
        self.seen.append(features)
        return MLPrediction(
            label=self.label,
            score=0.9 if self.label == "suspicious" else 0.01,
            threshold=0.06,
            model_version="ids-stub-001",
            predicted_at_utc=utc_now_iso(),
        )


def add_connection(
    engine,
    client_port: int,
    *,
    first=T0_UTC,
    last=None,
    gid: str | None = None,
    ingress: str | None = None,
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
                ingress_interface=ingress,
            )
        )
    return gid


def stored(engine) -> list:
    with engine.connect() as c:
        return c.execute(db.gateway_flows.select()).all()


def run(engine, pcap: Path, classifier=None, interface: str = "ens-lin") -> Counter:
    classifier = classifier or StubClassifier()
    return process_flows(
        engine, make_streamer(str(pcap)), interface, classifier, SETTINGS
    )


@requires_db
def test_linked_flow_is_stored_scored_and_schema_valid(engine, tmp_path):
    gid = add_connection(engine, 40000)
    stats = run(engine, write_pcap(tmp_path / "known.pcap", EXCHANGE))
    assert stats == Counter(seen=1, stored=1, linked=1, suspicious=1, alerts=1)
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
    assert "alerts" not in stats and "suspicious_unlinked" not in stats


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


# ---------- V5b: interface dedupe and network alerts ----------
LIN, WIN = "ens-lin", "ens-win"


def flow_on(engine, interface: str):
    [row] = [r for r in stored(engine) if r.capture_interface == interface]
    return row


def alerts(engine) -> list:
    with engine.connect() as c:
        return c.execute(db.network_alerts.select()).all()


def add_incident_correlation(engine, gid: str, state: str = "matched") -> str:
    incident_id = "linux-vm-01:INC-TEST-0001"
    with engine.begin() as c:
        c.execute(
            db.incidents.insert().values(
                endpoint_id="linux-vm-01",
                incident_id=incident_id,
                incident_version=1,
                document={},
            )
        )
        c.execute(
            db.incident_correlations.insert().values(
                endpoint_id="linux-vm-01",
                incident_id=incident_id,
                incident_version=1,
                connection_id="c1",
                gateway_connection_id=gid,
                state=state,
            )
        )
    return incident_id


@requires_db
def test_ingress_copy_arriving_second_takes_over_and_moves_the_alert(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    assert run(engine, pcap, interface=WIN)["alerts"] == 1  # alone so far: primary
    stats = run(engine, pcap, interface=LIN)
    assert stats["deduplicated"] == 0 and stats["alerts"] == 0
    lin, win = flow_on(engine, LIN), flow_on(engine, WIN)
    assert lin.duplicate_of is None and win.duplicate_of == lin.flow_id
    [alert] = alerts(engine)
    assert (alert.flow_id, alert.gateway_connection_id) == (lin.flow_id, gid)
    assert alert.alert_id == flows_mod.make_alert_id(gid)


@requires_db
def test_ingress_copy_first_makes_the_other_copy_a_duplicate(engine, tmp_path):
    add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    assert run(engine, pcap, interface=LIN)["alerts"] == 1
    stats = run(engine, pcap, interface=WIN)
    assert stats["deduplicated"] == 1 and stats["alerts"] == 0
    lin, win = flow_on(engine, LIN), flow_on(engine, WIN)
    assert lin.duplicate_of is None and win.duplicate_of == lin.flow_id
    [alert] = alerts(engine)
    assert alert.flow_id == lin.flow_id


@requires_db
def test_gateway_originated_connection_keeps_the_first_copy(engine, tmp_path):
    add_connection(engine, 40000, ingress=None)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    run(engine, pcap, interface=WIN)
    assert run(engine, pcap, interface=LIN)["deduplicated"] == 1
    win, lin = flow_on(engine, WIN), flow_on(engine, LIN)
    assert win.duplicate_of is None and lin.duplicate_of == win.flow_id
    assert [a.flow_id for a in alerts(engine)] == [win.flow_id]


@requires_db
def test_benign_ingress_copy_leaves_the_alert_on_the_copy_that_raised_it(
    engine, tmp_path
):
    """Documented limit: the alert is not withdrawn or moved to a benign primary."""
    add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    run(engine, pcap, interface=WIN)
    run(engine, pcap, StubClassifier("benign"), interface=LIN)
    win = flow_on(engine, WIN)
    assert win.duplicate_of == flow_on(engine, LIN).flow_id
    [alert] = alerts(engine)
    assert (alert.flow_id, alert.ml_label) == (win.flow_id, "suspicious")


@requires_db
def test_flows_far_apart_on_the_same_connection_are_not_copies(engine, tmp_path):
    """Segments of one long connection (active timeout) start ~60 s apart: not copies."""
    add_connection(engine, 40000, ingress=LIN)
    run(engine, write_pcap(tmp_path / "a.pcap", EXCHANGE), interface=LIN)
    later = write_pcap(tmp_path / "b.pcap", EXCHANGE, start=T0 + 60)
    run(engine, later, interface=WIN)
    assert [r.duplicate_of for r in stored(engine)] == [None, None]
    assert len(alerts(engine)) == 1  # one alert per connection


@requires_db
def test_alert_notifies_once_despite_replay_and_duplicate(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    with engine.connect() as listener:
        raw = listener.connection.driver_connection
        raw.autocommit = True
        raw.execute(f"LISTEN {flows_mod.NOTIFY_ALERT}")
        try:
            run(engine, pcap, interface=LIN)
            assert run(engine, pcap, interface=LIN) == Counter(seen=1, duplicate=1)
            run(engine, pcap, interface=WIN)
            payloads = [
                n.payload
                for n in raw.notifies(timeout=2)
                if n.channel == flows_mod.NOTIFY_ALERT
            ]
        finally:
            raw.execute("UNLISTEN *")
            raw.autocommit = (
                False  # back to the pool as it came: engine.begin() needs it
            )
    assert payloads == [flows_mod.make_alert_id(gid)]
    assert len(alerts(engine)) == 1


@requires_db
def test_suspicious_unlinked_flow_is_counted_not_alerted_nor_deduped(engine, tmp_path):
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    for interface in (LIN, WIN):
        assert run(engine, pcap, interface=interface)["suspicious_unlinked"] == 1
    assert alerts(engine) == []
    assert [r.duplicate_of for r in stored(engine)] == [None, None]


@requires_db
def test_benign_linked_flow_raises_no_alert(engine, tmp_path):
    add_connection(engine, 40000, ingress=LIN)
    stats = run(
        engine, write_pcap(tmp_path / "k.pcap", EXCHANGE), StubClassifier("benign")
    )
    assert stats["benign"] == 1 and "alerts" not in stats
    assert alerts(engine) == []


@requires_db
def test_alert_takes_the_incident_the_correlator_already_matched(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    incident_id = add_incident_correlation(engine, gid)
    run(engine, write_pcap(tmp_path / "k.pcap", EXCHANGE))
    [alert] = alerts(engine)
    assert alert.incident_id == incident_id


@requires_db
def test_alert_ignores_a_correlation_that_is_not_matched(engine, tmp_path):
    add_connection(engine, 40000, ingress=LIN)
    add_incident_correlation(engine, "gw:conn-test40000", state="ambiguous")
    run(engine, write_pcap(tmp_path / "k.pcap", EXCHANGE))
    [alert] = alerts(engine)
    assert alert.incident_id is None


@requires_db
def test_flow_insert_waits_for_the_connection_lock(engine, tmp_path):
    """The correlator (or the other interface's process) holding the connection lock
    blocks the insert until it commits, so neither side misses the other's row."""
    gid = add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "k.pcap", EXCHANGE)
    with engine.begin() as holder:
        db.lock_connection(holder, gid)
        worker = threading.Thread(target=run, args=(engine, pcap))
        worker.start()
        worker.join(timeout=1.5)
        assert worker.is_alive() and stored(engine) == []
    worker.join(timeout=10)
    assert not worker.is_alive() and len(stored(engine)) == 1


@requires_db
def test_suspicious_duplicate_of_a_benign_primary_raises_no_alert(engine, tmp_path):
    """Section 5.5: the ingress copy's verdict is the one shown."""
    add_connection(engine, 40000, ingress=LIN)
    pcap = write_pcap(tmp_path / "known.pcap", EXCHANGE)
    run(engine, pcap, StubClassifier("benign"), interface=LIN)
    assert run(engine, pcap, interface=WIN)["deduplicated"] == 1
    assert alerts(engine) == []


# ---------- V5d: a late flow announces itself to every matched incident ----------
def add_match(
    engine, gid: str, incident_id: str, *, version: int = 1, current: int = 1
) -> None:
    """Incident at version `current` with a matched correlation written for `version`."""
    with engine.begin() as c:
        c.execute(
            db.incidents.insert().values(
                endpoint_id="linux-vm-01",
                incident_id=incident_id,
                incident_version=current,
                document={},
            )
        )
        c.execute(
            db.incident_correlations.insert().values(
                endpoint_id="linux-vm-01",
                incident_id=incident_id,
                incident_version=version,
                connection_id="c1",
                gateway_connection_id=gid,
                state="matched",
            )
        )


@requires_db
def test_late_flow_notifies_every_matched_incident_once(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    add_match(engine, gid, "linux-vm-01:INC-A")
    add_match(engine, gid, "linux-vm-01:INC-B")
    add_match(engine, gid, "linux-vm-01:INC-OLD", version=1, current=2)
    with listening(engine, db.NOTIFY_EVENT) as events:
        run(engine, write_pcap(tmp_path / "k.pcap", EXCHANGE))
    assert sorted(e["id"] for e in events) == [
        "linux-vm-01:INC-A",
        "linux-vm-01:INC-B",
    ]
    [flow] = stored(engine)
    for e in events:
        assert e["type"] == "incident.updated"
        assert e["payload_summary"] == {
            "flow_id": flow.flow_id,
            "gateway_connection_id": gid,
            "ml_label": "suspicious",
        }


@requires_db
def test_replayed_flow_sends_no_event(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    add_match(engine, gid, "linux-vm-01:INC-A")
    pcap = write_pcap(tmp_path / "k.pcap", EXCHANGE)
    run(engine, pcap)
    with listening(engine, db.NOTIFY_EVENT) as events:
        assert run(engine, pcap) == Counter(seen=1, duplicate=1)
    assert events == []


@requires_db
def test_duplicate_copy_event_names_its_primary(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    add_match(engine, gid, "linux-vm-01:INC-A")
    pcap = write_pcap(tmp_path / "k.pcap", EXCHANGE)
    run(engine, pcap, interface=LIN)
    with listening(engine, db.NOTIFY_EVENT) as events:
        run(engine, pcap, interface=WIN)
    [event] = events
    assert event["payload_summary"]["duplicate_of"] == flow_on(engine, LIN).flow_id


@requires_db
def test_flow_without_a_matched_incident_sends_no_event(engine, tmp_path):
    gid = add_connection(engine, 40000, ingress=LIN)
    add_incident_correlation(engine, gid, state="ambiguous")
    pcap = write_pcap(tmp_path / "k.pcap", EXCHANGE)
    unlinked = write_pcap(tmp_path / "u.pcap", EXCHANGE, client_port=40009)
    with listening(engine, db.NOTIFY_EVENT) as events:
        run(engine, pcap)
        assert run(engine, unlinked)["unlinked"] == 1
    assert events == []


@requires_db
def test_incident_with_two_matched_rows_on_one_connection_gets_one_event(
    engine, tmp_path
):
    """Two host connections of one incident (or a pinned and a matched row) can point at
    the same gateway connection: still one event for that incident."""
    gid = add_connection(engine, 40000, ingress=LIN)
    add_match(engine, gid, "linux-vm-01:INC-A")
    with engine.begin() as c:
        c.execute(
            db.incident_correlations.insert().values(
                endpoint_id="linux-vm-01",
                incident_id="linux-vm-01:INC-A",
                incident_version=1,
                connection_id="c2",
                gateway_connection_id=gid,
                state="matched",
            )
        )
    with listening(engine, db.NOTIFY_EVENT) as events:
        run(engine, write_pcap(tmp_path / "k.pcap", EXCHANGE))
    assert [e["id"] for e in events] == ["linux-vm-01:INC-A"]
