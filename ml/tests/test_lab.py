"""Exercise the lab CLI against shared fixtures, without a live gateway."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "contracts" / "fixtures"
START = "2026-11-15T10:30:00Z"
END = "2026-11-15T11:00:00Z"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def flow():
    item = load(FIX / "flow_record_example.json")
    item["ml"].update(
        threshold=load(ROOT / "ml/reports/ids-rf-001.json")["threshold"],
        label="suspicious",
    )
    return item


@pytest.fixture
def row(flow):
    data = load(FIX / "flow_feature_fixture.json")["dataset_row"]
    data.update(
        IPV4_SRC_ADDR=flow["src_ip"],
        IPV4_DST_ADDR=flow["dst_ip"],
        L4_SRC_PORT=flow["src_port"],
        FIRST_SEEN_UTC=flow["first_seen_utc"],
    )
    return data


def run(tmp_path, *args, code=0):
    params = []
    for i, arg in enumerate(args):
        if isinstance(arg, (dict, list)):
            path = tmp_path / f"{i}.json"
            path.write_text(json.dumps(arg), encoding="utf8")
            arg = str(path)
        params.append(arg)
    p = subprocess.run(
        [sys.executable, "-m", "ml.lab", *params],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert p.returncode == code, (p.stdout, p.stderr)
    return json.loads(p.stdout) if code != 2 else p.stderr


def test_parity(tmp_path, flow, row):
    row["SRC_TO_DST_SECOND_BYTES"] = 0
    flow["features"] = dict(reversed(flow["features"].items()))
    assert run(tmp_path, "parity", flow, row)["matched"] == 24
    row["NUM_PKTS_UP_TO_128_BYTES"] += 1
    result = run(tmp_path, "parity", flow, row, code=1)
    assert (
        result["matched"] == 23
        and "num_pkts_up_to_128_bytes" in result["differences"][0]
    )


def test_wrong_segment(tmp_path, flow, row):
    row["FIRST_SEEN_UTC"] = START
    assert "segment" in run(tmp_path, "parity", flow, row, code=2)


def test_invalid_vector(tmp_path, flow, row):
    flow["features"]["in_bytes"] = True
    assert "in_bytes" in run(tmp_path, "parity", flow, row, code=2)


@pytest.mark.parametrize("name", ["L1", "N1"])
def test_scenario(tmp_path, flow, name):
    other = dict(
        flow, flow_id="gw:flow-2", ml=dict(flow["ml"], score=0, label="benign")
    )
    dup = dict(flow, flow_id="gw:flow-3", duplicate_of=flow["flow_id"])
    internal = dict(flow, flow_id="gw:flow-4", scope="gateway-internal")
    result = run(tmp_path, "scenario", name, [flow, other, dup, internal])
    assert (
        result["eligible"],
        result["flagged"],
        result["fraction"],
        result["excluded"],
    ) == (2, 1, 0.5, 2)
    assert result["eligible_flow_ids"] == [flow["flow_id"], other["flow_id"]]
    assert result["excluded_flow_ids"] == [dup["flow_id"], internal["flow_id"]]
    assert result["flagged_flow_ids"] == [flow["flow_id"]]


@pytest.mark.parametrize(
    "invalid",
    [{"model_version": "ids-dummy-001"}, {"threshold": 0.5}, {"label": "benign"}],
)
def test_invalid_prediction(tmp_path, flow, invalid):
    flow["ml"].update(invalid)
    assert "prediction" in run(tmp_path, "scenario", "L1", [flow], code=2)


def test_duplicate_flow(tmp_path, flow):
    assert "duplicate flow_id" in run(tmp_path, "scenario", "N1", [flow, flow], code=2)


@pytest.mark.parametrize("extra_seconds", [0, 1, 10, 15])
def test_noise_run_measures_full_window(monkeypatch, extra_seconds):
    monkeypatch.syspath_prepend(str(ROOT))
    from ml import lab

    hour = "2026-11-15T11:30:00Z"
    end = f"2026-11-15T11:30:{extra_seconds:02d}Z"
    manifest = dict(scenario="NOISE", endpoint_id="win", start_utc=START, end_utc=end)
    alerts = [dict(alert_id="a", created_utc=hour), dict(alert_id="b", created_utc=end)]
    incidents = [dict(endpoint_id="win", incident_id="i", detected_at_utc=hour)]
    result = lab.noise_run(manifest, alerts, incidents)
    count = int(extra_seconds > 0)
    assert result["seconds"] == 3600 + extra_seconds
    assert result["end"] == end
    assert result["alerts"] == result["endpoint_incidents"] == count
    expected = count * 3600 / (3600 + extra_seconds)
    assert result["alerts_per_hour"] == pytest.approx(expected)
    assert result["endpoint_incidents_per_hour"] == pytest.approx(expected)


@pytest.mark.parametrize(
    "end", ["2026-11-15T10:59:59.999Z", "2026-11-15T11:30:15.001Z"]
)
def test_noise_rejects_outside_bounds(monkeypatch, end):
    monkeypatch.syspath_prepend(str(ROOT))
    from ml import lab

    with pytest.raises(ValueError, match="30"):
        lab.noise(START, end, [])


def test_noise(tmp_path):
    a = {"alert_id": "a", "created_utc": START}
    b = {"alert_id": "b", "created_utc": END}
    result = run(tmp_path, "noise", START, END, [a, b, a])
    assert (result["alerts"], result["alerts_per_hour"]) == (1, 2)
    assert run(tmp_path, "noise", START, END, [])["alerts"] == 0


def test_invalid_windows_and_empty_scenario(tmp_path):
    assert "30" in run(tmp_path, "noise", END, START, [], code=2)
    assert "UTC" in run(tmp_path, "noise", START[:-1], END, [], code=2)
    assert "eligible" in run(tmp_path, "scenario", "L1", [], code=2)


def test_live_reader(monkeypatch, flow, row):
    import io
    from unittest.mock import Mock

    monkeypatch.syspath_prepend(str(ROOT))
    from ml import lab

    monkeypatch.setenv("NEXUS_DASHBOARD_TOKEN", "fixture-only")
    client = Mock()
    factory = Mock(return_value=client)
    monkeypatch.setattr(lab, "HTTPConnection", factory)
    reply = io.BytesIO(json.dumps(flow).encode())
    reply.status = 200
    client.getresponse.return_value = reply
    assert lab.parity(lab.live(flow["flow_id"]), row)["matched"] == 24
    factory.assert_called_once_with("127.0.0.1", 8000, timeout=10)
    client.request.assert_called_once_with(
        "GET",
        "/api/v1/network/flows/" + flow["flow_id"],
        headers={"Authorization": "Bearer fixture-only"},
    )
    client.close.assert_called_once()
    reply.status = 302
    with pytest.raises(ValueError, match="HTTP 302"):
        lab.live(flow["flow_id"])
    with pytest.raises(ValueError, match="invalid flow_id"):
        lab.live("../other")
    monkeypatch.delenv("NEXUS_DASHBOARD_TOKEN")
    with pytest.raises(ValueError, match="token"):
        lab.live(flow["flow_id"])


def test_alignment_only(tmp_path, flow, row):
    row["FIRST_SEEN_UTC"] = "2026-11-15T10:30:06.013Z"
    result = run(tmp_path, "parity", flow, row)
    assert result["start_delta_ms"] == 1 and result["matched"] == 24
    row["DURATION_IN"] += 1
    assert run(tmp_path, "parity", flow, row, code=1)["matched"] < 24
    row["FIRST_SEEN_UTC"] = "2026-11-15T10:30:06.010Z"
    assert "segment start" in run(tmp_path, "parity", flow, row, code=2)


def test_identity_errors(tmp_path, flow, row):
    row.update(
        IPV4_SRC_ADDR=flow["dst_ip"],
        IPV4_DST_ADDR=flow["src_ip"],
        L4_SRC_PORT=flow["dst_port"],
        L4_DST_PORT=flow["src_port"],
    )
    assert "direction" in run(tmp_path, "parity", flow, row, code=2)
    row["L4_SRC_PORT"] += 1
    assert "tuple" in run(tmp_path, "parity", flow, row, code=2)


def test_manifest_window(tmp_path):
    manifest = dict(scenario="NOISE", start_utc=START, end_utc=END, endpoint_id="win")
    alerts = [
        dict(alert_id="a", created_utc=START),
        dict(alert_id="b", created_utc=END),
    ]
    inc = dict(endpoint_id="win", incident_id="a", detected_at_utc=START)
    data = [
        inc,
        inc,
        dict(inc, incident_id="b", detected_at_utc=END),
        dict(inc, incident_id="c", endpoint_id="lin"),
    ]
    result = run(tmp_path, "noise-run", manifest, alerts, data)
    assert (
        result["start"],
        result["end"],
        result["alerts"],
        result["endpoint_incidents"],
    ) == (START, END, 1, 1)
    assert result["endpoint_incidents_per_hour"] == result["alerts_per_hour"] == 2
    assert "conflicting" in run(
        tmp_path,
        "noise-run",
        manifest,
        [],
        [inc, dict(inc, detected_at_utc=END)],
        code=2,
    )
    assert "NOISE" in run(
        tmp_path, "noise-run", dict(manifest, scenario="L1"), [], [], code=2
    )


def test_gateway_tls(monkeypatch, flow):
    import io
    from unittest.mock import Mock

    monkeypatch.syspath_prepend(str(ROOT))
    from ml import lab

    monkeypatch.setenv("NEXUS_DASHBOARD_TOKEN", "fixture-only")
    factory = Mock()
    context = Mock()
    monkeypatch.setattr(lab, "HTTPSConnection", factory)
    monkeypatch.setattr(lab.ssl, "create_default_context", context)
    reply = io.BytesIO(json.dumps(flow).encode())
    reply.status = 200
    factory.return_value.getresponse.return_value = reply
    assert lab.live(flow["flow_id"], "ca.pem") == flow
    context.assert_called_once_with(cafile="ca.pem")
    factory.assert_called_once_with(
        "192.168.10.1", 8443, timeout=10, context=context.return_value
    )
    reply.status = 403
    with pytest.raises(ValueError, match="HTTP 403"):
        lab.live(flow["flow_id"], "ca.pem")


def test_independent_capture(tmp_path, flow):
    pytest.importorskip("scapy")
    from datetime import datetime

    from nexus_ml.features import FEATURE_ORDER, from_dataset_row
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    # IP lengths (including headers). The Ethernet headers must not contribute.
    exchange = [
        (True, "S", 60),
        (False, "SA", 60),
        (True, "A", 128),
        (True, "PA", 129),
        (False, "PA", 256),
        (False, "PA", 257),
        (True, "PA", 512),
        (False, "PA", 513),
        (False, "PA", 1024),
        (False, "PA", 1025),
        (False, "PA", 1514),
        (False, "A", 1600),
        (True, "FA", 52),
        (False, "R", 40),
    ]
    packets = []
    for i, (out, flags, size) in enumerate(exchange):
        a, b = ("src", "dst") if out else ("dst", "src")
        pkt = (
            Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
            / IP(src=flow[a + "_ip"], dst=flow[b + "_ip"])
            / TCP(sport=flow[a + "_port"], dport=flow[b + "_port"], flags=flags)
            / (b"x" * (size - 40))
        )
        pkt.time = datetime.fromisoformat(flow["first_seen_utc"]).timestamp() + i / 100
        packets.append(pkt)
    path = str(tmp_path / "one.pcap")
    wrpcap(path, packets)
    row = run(tmp_path, "pcap-row", path)
    assert row["FIRST_SEEN_UTC"] == flow["first_seen_utc"]
    assert (row["IN_BYTES"], row["OUT_BYTES"], row["IN_PKTS"], row["OUT_PKTS"]) == (
        881,
        6289,
        5,
        9,
    )
    assert (
        row["DURATION_IN"],
        row["DURATION_OUT"],
        row["FLOW_DURATION_MILLISECONDS"],
    ) == (120, 120, 130)
    assert (row["TCP_FLAGS"], row["CLIENT_TCP_FLAGS"], row["SERVER_TCP_FLAGS"]) == (
        31,
        27,
        30,
    )
    assert (row["LONGEST_FLOW_PKT"], row["SHORTEST_FLOW_PKT"]) == (1600, 40)
    assert [v for k, v in row.items() if k.startswith("NUM_PKTS_")] == [5, 2, 2, 2, 2]
    flow["last_seen_utc"] = "2026-11-15T10:30:06.142Z"
    flow["features"] = dict(zip(FEATURE_ORDER, from_dataset_row(row), strict=True))
    assert run(tmp_path, "parity", flow, row)["matched"] == 24
    for subset, error in [
        (packets[1:], "SYN"),
        (packets[:-2], "close"),
        (packets + packets, "ambiguous"),
    ]:
        wrpcap(path, subset)
        assert error in run(tmp_path, "pcap-row", path, code=2)
    packets[-1].time += 16
    wrpcap(path, packets)
    assert "timeout" in run(tmp_path, "pcap-row", path, code=2)
