"""Tests for server/correlator.py (R5): the four states, score formula, pin, clock offset.

Acceptance (Gate G1): the L1 fixture connection matches the gateway fixture row with
score >= 1.5 and produces the Correlation shown in server_incident_view_linux_l1.json.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from nexus_contracts import (
    Correlation,
    GatewayConnection,
    Incident,
    validate_against_schema,
)
from server import correlator as c

FIXTURES = Path(__file__).resolve().parents[2] / "contracts" / "fixtures"
IPS = {"linux-vm-01": ["192.168.10.10"], "windows-vm-01": ["192.168.20.10"]}


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def incident() -> Incident:
    return Incident.model_validate(load("incident_linux_l1.json"))


@pytest.fixture
def conn(incident: Incident):
    return incident.connections[0]


@pytest.fixture
def gw() -> GatewayConnection:
    return GatewayConnection.model_validate(load("gateway_connection_example.json"))


def gw_variant(gw: GatewayConnection, **changes) -> GatewayConnection:
    return gw.model_copy(update=changes)


def at(conn, seconds: float):
    return c.parse_utc(conn.first_seen_utc) + timedelta(seconds=seconds)


# ---------- Gate G1: fixture L1 ----------
def test_l1_fixture_matches_with_strong_score(incident, conn, gw):
    corr, applied = c.correlate(
        incident.endpoint_id, conn, [gw], now=at(conn, 1.9), endpoint_ips=IPS
    )
    assert corr.state == "matched"
    assert corr.gateway_connection_id == gw.gateway_connection_id
    assert corr.score is not None and corr.score >= c.STRONG_SCORE
    # 1.0 tuple + 0.5 direction + 0.5 owns IP + (0.5 - 0.012/5) time = 2.4976
    assert corr.score == pytest.approx(2.498, abs=1e-3)
    assert corr.basis == "observed"
    assert applied is None


def test_l1_correlation_agrees_with_server_view_fixture(incident, conn, gw):
    view = load("server_incident_view_linux_l1.json")
    expected = Correlation.model_validate(view["server"]["correlations"][0])
    corr, _ = c.correlate(
        incident.endpoint_id, conn, [gw], now=at(conn, 1.9), endpoint_ips=IPS
    )
    assert (corr.connection_id, corr.state, corr.gateway_connection_id, corr.basis) == (
        expected.connection_id,
        expected.state,
        expected.gateway_connection_id,
        expected.basis,
    )
    assert corr.score == pytest.approx(expected.score, abs=0.01)
    # The produced object fits the contract when placed in the server view.
    view["server"]["correlations"] = [corr.model_dump(mode="json", exclude_none=True)]
    validate_against_schema("server_incident_view", view)


def test_updated_utc_format(incident, conn, gw):
    corr, _ = c.correlate(
        incident.endpoint_id, conn, [gw], now=at(conn, 1.9), endpoint_ips=IPS
    )
    assert corr.updated_utc == "2026-11-15T10:30:07.900Z"


# ---------- score components ----------
def test_reverse_tuple_with_inbound_direction_is_consistent(conn, gw):
    inbound = conn.model_copy(
        update={
            "direction": "inbound",
            "src_ip": conn.dst_ip,
            "src_port": conn.dst_port,
            "dst_ip": conn.src_ip,
            "dst_port": conn.src_port,
        }
    )
    assert c.direction_consistent(inbound, gw)
    corr, _ = c.correlate(
        "linux-vm-01", inbound, [gw], now=at(conn, 1), endpoint_ips=IPS
    )
    assert corr.state == "matched"


def test_direction_mismatch_is_negative_not_disqualifying(conn, gw):
    wrong_dir = conn.model_copy(update={"direction": "inbound"})
    t = c.parse_utc(conn.first_seen_utc)
    s = c.score("linux-vm-01", wrong_dir, gw, t=t, endpoint_ips=IPS)
    # 1.0 - 0.5 + owns? inbound -> local ip is dst 192.168.20.10, not linux-vm-01's -> -1.0
    assert s == pytest.approx(1.0 - 0.5 - 1.0 + (0.5 - 0.012 / 5))
    # Same mismatch but the endpoint owns the IP: 1.0 - 0.5 + 0.5 + time. Strong only when
    # dt == 0 exactly, so in practice a direction mismatch needs both other signals (spec 5.2).
    s2 = c.score("windows-vm-01", wrong_dir, gw, t=t, endpoint_ips=IPS)
    assert s2 == pytest.approx(1.4976)
    assert s2 < c.STRONG_SCORE


def test_time_component_reaches_zero_at_tolerance(conn, gw):
    t = c.parse_utc(gw.first_seen_utc) - timedelta(seconds=c.MATCH_TOLERANCE_SECONDS)
    assert c.score("linux-vm-01", conn, gw, t=t, endpoint_ips=IPS) == pytest.approx(2.0)


def test_unknown_endpoint_ip_alone_still_matches_on_direction_and_time(conn, gw):
    corr, _ = c.correlate("linux-vm-01", conn, [gw], now=at(conn, 1), endpoint_ips={})
    # 1.0 + 0.5 - 1.0 + 0.4976 = 0.9976 -> not strong
    assert corr.state == "pending"


# ---------- filtering ----------
def test_other_tuple_or_protocol_is_not_a_candidate(conn, gw):
    rows = [
        gw_variant(gw, gateway_connection_id="gw:other-port", orig_src_port=51543),
        gw_variant(gw, gateway_connection_id="gw:udp", protocol="UDP"),
    ]
    corr, _ = c.correlate("linux-vm-01", conn, rows, now=at(conn, 1), endpoint_ips=IPS)
    assert corr.state == "pending"


def test_row_outside_tolerance_is_not_a_candidate(conn, gw):
    late = gw_variant(
        gw, first_seen_utc=c.format_utc(at(conn, c.MATCH_TOLERANCE_SECONDS + 0.5))
    )
    corr, _ = c.correlate(
        "linux-vm-01", conn, [late], now=at(conn, 10), endpoint_ips=IPS
    )
    assert corr.state == "pending"


# ---------- four states ----------
def test_port_reuse_is_ambiguous_and_lists_all_candidates(conn, gw):
    reused = gw_variant(
        gw,
        gateway_connection_id="gw:conn-00501",
        first_seen_utc="2026-11-15T10:30:08.000Z",
    )
    corr, _ = c.correlate(
        "linux-vm-01", conn, [reused, gw], now=at(conn, 3), endpoint_ips=IPS
    )
    assert corr.state == "ambiguous"
    assert corr.gateway_connection_id is None
    ids = [cand["gateway_connection_id"] for cand in corr.candidates]
    assert ids == ["gw:conn-00500", "gw:conn-00501"]  # best score first, never a winner
    assert all(cand["score"] >= c.STRONG_SCORE for cand in corr.candidates)


def test_pending_then_matched_when_registry_row_arrives_late(conn, gw):
    first, _ = c.correlate("linux-vm-01", conn, [], now=at(conn, 1), endpoint_ips=IPS)
    assert first.state == "pending"
    retry, _ = c.correlate(
        "linux-vm-01", conn, [gw], now=at(conn, 61), endpoint_ips=IPS
    )
    assert retry.state == "matched"
    assert retry.gateway_connection_id == gw.gateway_connection_id


def test_pending_becomes_unmatched_after_window(conn):
    edge, _ = c.correlate(
        "linux-vm-01",
        conn,
        [],
        now=at(conn, c.PENDING_RETRY_SECONDS - 1),
        endpoint_ips=IPS,
    )
    assert edge.state == "pending"
    corr, _ = c.correlate(
        "linux-vm-01",
        conn,
        [],
        now=at(conn, c.PENDING_RETRY_SECONDS + 1),
        endpoint_ips=IPS,
    )
    assert corr.state == "unmatched"
    # No health marker yet: coverage unknown, so never claim confirmed absence.
    assert corr.note == c.NOTE_COVERAGE_UNKNOWN
    assert corr.candidates == []


LATE = c.PENDING_RETRY_SECONDS + 1


def test_unmatched_no_candidate_with_healthy_registry_is_no_gateway_record(conn):
    corr, _ = c.correlate(
        "linux-vm-01",
        conn,
        [],
        now=at(conn, LATE),
        endpoint_ips=IPS,
        registry_coverage_ok=True,
    )
    assert (corr.state, corr.note, corr.candidates) == (
        "unmatched",
        c.NOTE_NO_RECORD,
        [],
    )


@pytest.mark.parametrize("coverage", [None, False])
def test_unmatched_no_candidate_with_unknown_coverage(conn, coverage):
    corr, _ = c.correlate(
        "linux-vm-01",
        conn,
        [],
        now=at(conn, LATE),
        endpoint_ips=IPS,
        registry_coverage_ok=coverage,
    )
    assert (corr.state, corr.note) == ("unmatched", c.NOTE_COVERAGE_UNKNOWN)


@pytest.mark.parametrize("coverage", [None, True])
def test_unmatched_with_weak_candidates_lists_them(conn, gw, coverage):
    # Endpoint IP unknown: 1.0 + 0.5 - 1.0 + 0.4976 = 0.998 < 1.5
    corr, _ = c.correlate(
        "linux-vm-01",
        conn,
        [gw],
        now=at(conn, LATE),
        endpoint_ips={},
        registry_coverage_ok=coverage,
    )
    assert (corr.state, corr.note) == ("unmatched", c.NOTE_NO_QUALIFYING)
    assert corr.candidates == [
        {"gateway_connection_id": "gw:conn-00500", "score": 0.998}
    ]
    assert corr.gateway_connection_id is None


def test_weak_only_candidates_are_not_matched(conn, gw):
    # Wrong direction and endpoint does not own the IP: 1.0 - 0.5 - 1.0 + ~0.5 < 1.5
    wrong = conn.model_copy(update={"direction": "inbound"})
    corr, _ = c.correlate("linux-vm-01", wrong, [gw], now=at(conn, 1), endpoint_ips=IPS)
    assert corr.state == "pending"


# ---------- clock offset (section 5.6) ----------
def test_negative_clock_offset_endpoint_behind(conn, gw):
    # Endpoint clock 3 s behind (offset = endpoint - server = -3000 ms): the host says
    # 10:30:03.012 for a connection the gateway saw at 10:30:06.012.
    behind = conn.model_copy(update={"first_seen_utc": "2026-11-15T10:30:03.012Z"})
    t, applied = c.host_time(behind, -3000.0)
    assert applied == -3000.0
    assert c.format_utc(t) == "2026-11-15T10:30:06.012Z"
    corr, _ = c.correlate(
        "linux-vm-01",
        behind,
        [gw],
        now=at(conn, 5),
        endpoint_ips=IPS,
        clock_offset_ms=-3000.0,
    )
    assert (corr.state, corr.score) == ("matched", 2.5)


def test_small_clock_offset_is_not_applied(conn, gw):
    corr, applied = c.correlate(
        "linux-vm-01",
        conn,
        [gw],
        now=at(conn, 1),
        endpoint_ips=IPS,
        clock_offset_ms=200.0,
    )
    assert applied is None
    assert corr.state == "matched"


def test_large_clock_offset_is_applied_and_reported(conn, gw):
    # Host clock 3 s ahead: host says 10:30:09.012 for a connection the gateway saw at 10:30:06.012.
    skewed = conn.model_copy(update={"first_seen_utc": "2026-11-15T10:30:09.012Z"})
    corr, applied = c.correlate(
        "linux-vm-01",
        skewed,
        [gw],
        now=at(conn, 5),
        endpoint_ips=IPS,
        clock_offset_ms=3000.0,
    )
    assert applied == 3000.0
    assert corr.state == "matched"
    assert corr.score == pytest.approx(2.5)


# ---------- pin ----------
def test_pin_is_inferred_and_noted(conn):
    corr = c.pin(conn.connection_id, "gw:conn-00501", now=at(conn, 30))
    assert corr.state == "matched"
    assert corr.basis == "inferred"
    assert corr.note == "analyst pinned"
    Correlation.model_validate(corr.model_dump(mode="json", exclude_none=True))


def test_correlation_serializes_without_nones(conn):
    corr, _ = c.correlate("linux-vm-01", conn, [], now=at(conn, 1), endpoint_ips=IPS)
    dumped = corr.model_dump(mode="json", exclude_none=True)
    assert dumped == {
        "connection_id": conn.connection_id,
        "state": "pending",
        "candidates": [],
        "updated_utc": c.format_utc(at(conn, 1)),
    }


# ---------- carry_pin (P6) ----------
def _amb() -> Any:
    return c.Correlation(
        connection_id="conn-1",
        state="ambiguous",
        candidates=[
            {"gateway_connection_id": "gw:a", "score": 2.4},
            {"gateway_connection_id": "gw:b", "score": 2.1},
        ],
        updated_utc="2026-11-15T10:30:09.000Z",
    )


def test_carry_pin_takes_the_stored_candidate_score() -> None:
    out = c.carry_pin(_amb(), 1, "gw:b", "analyst pinned by user:bob: pcap")
    assert out is not None
    assert (out.state, out.gateway_connection_id, out.score, out.basis) == (
        "matched",
        "gw:b",
        2.1,
        "inferred",
    )
    assert out.note == "analyst pinned by user:bob: pcap [carried from v1]"
    assert out.candidates == _amb().candidates
    assert out.updated_utc == _amb().updated_utc


def test_carry_pin_keeps_the_originally_pinned_version() -> None:
    out = c.carry_pin(
        _amb(), 2, "gw:a", "analyst pinned by user:bob: x [carried from v1]"
    )
    assert (
        out is not None
        and out.note == "analyst pinned by user:bob: x [carried from v1]"
    )


def test_carry_pin_needs_ambiguous_and_the_same_candidate() -> None:
    assert c.carry_pin(_amb(), 1, "gw:zzz", "analyst pinned by user:bob: x") is None
    for state in ("matched", "pending", "unmatched"):
        corr = _amb().model_copy(update={"state": state})
        assert c.carry_pin(corr, 1, "gw:a", "analyst pinned by user:bob: x") is None
