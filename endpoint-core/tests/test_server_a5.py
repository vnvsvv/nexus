"""T11, T14 and the server half of T12 (harness R): the REAL API, registry and correlator on PostgreSQL, through an injected
Starlette ``TestClient`` (no socket, no TLS).

Skipped unless the server packages are installed AND ``NEXUS_TEST_DB_URL`` names a database whose name contains "test". Each
run creates its own schema and drops it. The events and the conntrack line are contract FIXTURES: **this is not Gate G1 and no
live validation.**

    pip install -e . && pip install -r server/requirements.txt && pip install -e ./endpoint-core
    NEXUS_TEST_DB_URL=postgresql+psycopg://.../nexus_test pytest endpoint-core/tests/test_server_a5.py -rs
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone

import pytest
from a5_support import ENDPOINT, ROOT, advance_to_closed, l1_publish, real_pipe
from nexus_contracts import validate_against_schema
from nexus_endpoint_core.clock import ClockOffset
from nexus_endpoint_core.config import AgentConfig
from nexus_endpoint_core.incident import PendingVersion
from nexus_endpoint_core.publisher import Publisher
from nexus_endpoint_core.store import IncidentStore
from nexus_endpoint_core.telemetry import HealthReport
from nexus_endpoint_core.transport import Deliverer, HeartbeatSender
from test_incident_a4a import shipped  # noqa: F401 - pytest fixture

pytest.importorskip("sqlalchemy", reason="server packages not installed")
pytest.importorskip("psycopg", reason="server packages not installed")
pytest.importorskip("fastapi", reason="server packages not installed")

from sqlalchemy import create_engine, select, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

TEST_DB_URL = os.environ.get("NEXUS_TEST_DB_URL", "")
if not TEST_DB_URL or "test" not in (make_url(TEST_DB_URL).database or ""):
    pytest.skip("NEXUS_TEST_DB_URL unset, or its database name does not contain 'test'", allow_module_level=True)

sys.path.insert(0, str(ROOT))            # `server` is not an installable package (server/tests/conftest.py does the same)

from fastapi.testclient import TestClient  # noqa: E402
from server import correlator, db, registry  # noqa: E402
from server.api import create_app, hash_token  # noqa: E402
from server.config import Settings  # noqa: E402

DASH, LIN_TOKEN, WIN_TOKEN = "dashboard-test", "linux-test", "windows-test"
BASE = "https://testserver/api/v1"
FIXTURES = ROOT / "contracts" / "fixtures"
ENDPOINT_IP = "192.168.10.10"


@pytest.fixture(scope="module")
def schema_engine():
    schema = f"nexus_a5_{secrets.token_hex(4)}"
    admin = create_engine(TEST_DB_URL)
    with admin.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(TEST_DB_URL, connect_args={"options": f"-csearch_path={schema}"})
    try:
        yield engine
    finally:
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture()
def database(schema_engine):
    db.create_all(schema_engine)
    with schema_engine.begin() as conn:
        conn.execute(db.endpoints.insert(), [
            {"endpoint_id": ENDPOINT, "os": "linux", "token_hash": hash_token(LIN_TOKEN)},
            {"endpoint_id": "windows-vm-01", "os": "windows", "token_hash": hash_token(WIN_TOKEN)}])
    yield schema_engine
    db.metadata.drop_all(schema_engine)


def client_for(engine) -> TestClient:
    app = create_app(engine, Settings(db_url="unused", dashboard_token=DASH))
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)     # a 500 is an answer


def view(client: TestClient, iid: str) -> dict:
    response = client.get(f"{BASE}/incidents/{iid}", headers={"Authorization": f"Bearer {DASH}"})
    assert response.status_code == 200
    body = response.json()
    assert validate_against_schema("server_incident_view", body) == []
    return body


def rows(store: IncidentStore) -> list[tuple]:
    return [tuple(r) for r in store._conn.execute(
        "SELECT state, server_status, attempts, last_code FROM incident_version ORDER BY incident_id, version")]


def deliver(store: IncidentStore, client: TestClient, token: str = LIN_TOKEN):
    deliverer = Deliverer(store, client, BASE, token)
    return deliverer, deliverer.tick()


# ------------------------------------------------------------------ T11: real API delivery
def test_t11_real_builder_versions_are_stored_and_readable(tmp_path, database, shipped):  # noqa: F811
    client = client_for(database)
    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        pipe = real_pipe(shipped, store)
        publisher = Publisher(pipe.builder, store)
        publisher.publish()
        advance_to_closed(pipe)
        publisher.publish()
        frozen = [bytes(r[0]) for r in store._conn.execute("SELECT document FROM incident_version ORDER BY version")]
        assert len(frozen) == 2
        _, result = deliver(store, client)
        assert (result.stored, result.rejected, result.transient, result.paused) == (2, 0, 0, False)
    last = json.loads(frozen[-1])
    assert view(client, last["incident_id"])["incident"] == last


def test_t11_an_older_version_is_stale_and_a_repeat_is_duplicate(tmp_path, database):
    client = client_for(database)
    iid = json.loads((FIXTURES / "incident_linux_l1.json").read_text(encoding="utf-8"))["incident_id"]

    def version(n: int) -> PendingVersion:
        doc = json.loads((FIXTURES / "incident_linux_l1.json").read_text(encoding="utf-8"))
        doc["incident_version"] = n
        return PendingVersion(iid, n, doc["status"], f"fp-{n}", json.dumps(doc).encode("utf-8"))

    for name, n, expected in (("a", 2, "stored"), ("b", 1, "stale"), ("c", 2, "duplicate")):
        with IncidentStore.open(tmp_path / f"{name}.db", endpoint_id=ENDPOINT) as store:
            store.persist([version(n)])
            _, result = deliver(store, client)
            assert getattr(result, expected) == 1
            assert rows(store)[0][:2] == ("delivered", expected)
    assert view(client, iid)["incident"]["incident_version"] == 2


def test_t11_same_version_with_other_content_is_answered_duplicate_and_not_stored(database):
    """Why the store refuses a second byte string for one version: the server would not notice it."""
    client = client_for(database)
    doc = json.loads((FIXTURES / "incident_linux_l1.json").read_text(encoding="utf-8"))
    headers = {"Authorization": f"Bearer {LIN_TOKEN}"}
    assert client.post(f"{BASE}/incidents", json=doc, headers=headers).json()["status"] == "stored"
    changed = {**doc, "title": doc["title"] + " (changed)"}
    assert client.post(f"{BASE}/incidents", json=changed, headers=headers).json()["status"] == "duplicate"
    assert view(client, doc["incident_id"])["incident"] == doc


@pytest.mark.parametrize("break_it", ["scoped_ip", "duplicate_connection_id"])
def test_t11_contract_valid_but_unstorable_is_permanently_rejected(tmp_path, database, shipped, break_it):  # noqa: F811
    client = client_for(database)
    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        with IncidentStore.open(tmp_path / "source.db", endpoint_id=ENDPOINT) as source:
            (bad,) = l1_publish(shipped, source)
        if break_it == "scoped_ip":
            bad["connections"][0]["dst_ip"] = "fe80::1%eth0"
        else:
            bad["connections"].append(dict(bad["connections"][0]))
        assert validate_against_schema("incident", bad) == []          # the contract accepts it: only the server refuses
        store.persist([PendingVersion(bad["incident_id"], 1, bad["status"], "fp", json.dumps(bad).encode("utf-8"))])
        l1_publish(shipped, store)                                     # a second, good incident behind it
        _, result = deliver(store, client)
        assert (result.stored, result.rejected, result.transient, result.paused) == (1, 1, 0, False)
        ((_, _, _, code),) = [r for r in rows(store) if r[0] == "rejected"]
        assert code.startswith("http_400:")


@pytest.mark.parametrize("token", [WIN_TOKEN, "not-a-token", DASH])
def test_t11_a_token_that_is_not_this_endpoints_pauses_delivery(tmp_path, database, shipped, token):  # noqa: F811
    client = client_for(database)
    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        l1_publish(shipped, store)
        deliverer, result = deliver(store, client, token)
        assert result.paused is True and result.delivered == 0 and deliverer.paused_until_ms > 0
        assert rows(store) == [("pending", None, 0, None)]


def test_t11_a_server_fault_is_a_transient_500(tmp_path, shipped):  # noqa: F811
    client = client_for(create_engine("postgresql+psycopg://nobody@127.0.0.1:1/never_used?connect_timeout=2"))
    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        l1_publish(shipped, store)
        _, result = deliver(store, client)
        assert (result.transient, result.rejected, result.paused) == (1, 0, False)
        assert rows(store) == [("pending", None, 1, "http_500")]


# ------------------------------------------------------------------ T12 (server half) and T14
def heartbeat_config(tmp_path) -> AgentConfig:
    return AgentConfig(ENDPOINT, "linux", BASE, LIN_TOKEN, tmp_path / "unused.db")


def conntrack_new_line() -> str:
    """The gateway fixture connection as ``conntrack -E -o timestamp,extended`` prints a NEW event (SYNTHETIC)."""
    g = json.loads((FIXTURES / "gateway_connection_example.json").read_text(encoding="utf-8"))
    at = datetime.fromisoformat(g["first_seen_utc"].replace("Z", "+00:00"))
    src, sport, dst, dport = g["orig_src_ip"], g["orig_src_port"], g["orig_dst_ip"], g["orig_dst_port"]
    return (f"[{int(at.timestamp())}.{at.microsecond:06d}] [NEW] ipv4     2 tcp      6 120 SYN_SENT "
            f"src={src} dst={dst} sport={sport} dport={dport} [UNREPLIED] src={dst} dst={src} sport={dport} dport={sport}")


@pytest.mark.parametrize("ahead_s, beats, state, applied_s", [
    (0.0, True, "matched", None),        # T14
    (8.0, True, "matched", 8.0),         # outside the 5 s window without the offset
    (0.1, True, "matched", None),        # below 250 ms the correlator applies nothing
    (8.0, False, "pending", None),       # control: the same skew without a heartbeat does not match
], ids=["l1", "offset_applied", "offset_below_threshold", "control_no_heartbeat"])
def test_t14_fixture_events_reach_a_correlation(tmp_path, database, shipped, ahead_s, beats, state, applied_s):  # noqa: F811
    client = client_for(database)
    if beats:
        scheduler = [0.0]
        sender = HeartbeatSender(client, heartbeat_config(tmp_path), health=lambda: HealthReport("ok", 0),
                                 offset=ClockOffset(wall_ms=lambda: (time.time() + ahead_s) * 1000.0),
                                 ip_addresses=lambda: [ENDPOINT_IP], monotonic=lambda: scheduler[0])
        assert sender.tick().sampled
        scheduler[0] += 30
        assert sender.tick().sampled                                  # this one carries the measured offset
        with database.connect() as conn:
            row = conn.execute(select(db.endpoints).where(db.endpoints.c.endpoint_id == ENDPOINT)).one()
        assert row.clock_offset_ms == pytest.approx(ahead_s * 1000.0, abs=100.0)
        assert (row.ip_addresses, row.sensor_status, row.dry_run) == ([ENDPOINT_IP], "ok", True)

    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        (document,) = l1_publish(shipped, store, shift_s=ahead_s)
        _, result = deliver(store, client)
        assert result.stored == 1

    settings = registry.load_registry_settings({})
    line = conntrack_new_line()
    assert registry.process_lines(database, [line], settings) == 1
    gateway_id = registry.connection_id(registry.parse_line(line))

    host_time = datetime(2026, 11, 15, 10, 30, 11, tzinfo=timezone.utc)      # 5 s after the fixture connection
    ips = None if beats else {ENDPOINT: (ENDPOINT_IP,)}                      # with a heartbeat its IPs are enough
    counts = correlator.sweep(database, now=host_time, endpoint_ips=ips)
    assert counts == {state: 1}

    body = view(client, document["incident_id"])
    assert body["incident"] == document                                      # the server never edits the endpoint document
    (found,) = body["server"]["correlations"]
    assert found["state"] == state
    applied = body["server"].get("clock_offset_applied_ms")
    assert applied is None if applied_s is None else applied == pytest.approx(applied_s * 1000.0, abs=100.0)
    if state == "matched":
        assert found["gateway_connection_id"] == gateway_id and found["score"] >= 1.5
        (evidence,) = body["server"]["network_evidence"]
        assert evidence["gateway_connection"]["gateway_connection_id"] == gateway_id
