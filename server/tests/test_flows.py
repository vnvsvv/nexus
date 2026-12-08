"""Tests for server/flows.py, step V2: NFStream -> nf-lite-1 parity on a synthetic pcap.

scapy writes a pcap with a known initiator and IP sizes on every packet-size bin edge, NFStream
reads it offline with the contract settings, and the features must equal a hand-computed
vector, and the dataset path (from_dataset_row) on the same flow written as a UQ NetFlow row.
"""

from __future__ import annotations

import math
from pathlib import Path

from nexus_ml.features import FEATURE_ORDER, from_dataset_row
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from nexus_contracts import NfLite1
from server.flows import flow_features, make_streamer

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
T0 = 1_700_000_000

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


def write_pcap(path: Path, exchange, *, client_port: int = 40000) -> Path:
    packets = []
    for i, (sender, flags, ip_size) in enumerate(exchange):
        src, dst, sport, dport = (
            (CLIENT, SERVER, client_port, 80)
            if sender == "c"
            else (SERVER, CLIENT, 80, client_port)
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
    mid_flow = [("s", "PA", 1514), ("c", "A", 52), ("s", "PA", 600), ("c", "FA", 52)]
    flow = only_flow(write_pcap(tmp_path / "mid.pcap", mid_flow, client_port=40001))
    assert (flow.src_ip, flow.dst_ip) == (SERVER, CLIENT)
    features = flow_features(flow)
    assert features.l4_dst_port == 40001
    assert (features.in_bytes, features.out_bytes) == (2114, 104)
