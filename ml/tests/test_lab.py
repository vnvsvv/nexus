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


@pytest.mark.parametrize(
    "invalid",
    [{"model_version": "ids-dummy-001"}, {"threshold": 0.5}, {"label": "benign"}],
)
def test_invalid_prediction(tmp_path, flow, invalid):
    flow["ml"].update(invalid)
    assert "prediction" in run(tmp_path, "scenario", "L1", [flow], code=2)


def test_duplicate_flow(tmp_path, flow):
    assert "duplicate flow_id" in run(tmp_path, "scenario", "N1", [flow, flow], code=2)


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
