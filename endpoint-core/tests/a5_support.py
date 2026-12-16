"""Shared helpers for the A5-1 tests (store, publisher, delivery): real builder versions, synthetic documents for the
store-only cases, a stand-in clock, and the two HTTP harnesses (the repo's mock server, a local stdlib fault stub).

Synthetic evidence stays labelled synthetic: ``fake_version`` documents are NOT contract-valid incidents and are only used
where the store never validates content (identity, bytes, limits)."""
from __future__ import annotations

import importlib.util
import json
import threading
from collections.abc import Callable
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from nexus_contracts import HostEvent
from nexus_endpoint_core import ProcessGraph, RuleEngine, format_utc, parse_utc
from nexus_endpoint_core.incident import IncidentBuilder, PendingVersion
from nexus_endpoint_core.publisher import Publisher
from test_incident_a4a import LIN, PY, lin, scan
from test_incident_a4b_b import lab, threshold_pipe

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT = LIN                                   # the builder's endpoint id; stores in these tests use the same one


class Clock:
    """A settable millisecond clock."""

    def __init__(self, start: int = 1_800_000_000_000) -> None:
        self.now = start

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: float) -> int:
        self.now += int(seconds * 1000)
        return self.now


def fake_version(incident_id: str = f"{ENDPOINT}:INC-20261115T100000-0001", version: int = 1, *, status: str = "open",
                 pad: int = 0, tag: str = "") -> PendingVersion:
    """SYNTHETIC: a minimal document carrying only the keys the store checks. ``pad`` makes it larger, ``tag`` different."""
    body = {"endpoint_id": ENDPOINT, "incident_id": incident_id, "incident_version": version, "status": status,
            "tag": tag, "pad": "x" * pad}
    return PendingVersion(incident_id, version, status, f"fp-{version}-{tag}",
                          json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def incident_id(n: int) -> str:
    return f"{ENDPOINT}:INC-20261115T100000-{n:04d}"


# ------------------------------------------------------------------ real builder versions
def real_pipe(shipped, store):
    """A real engine + builder (strict off) whose incident ids come from the store, as in production."""
    return threshold_pipe(shipped, id_factory=store.new_incident_id)


def advance_to_closed(pipe) -> None:
    pipe.feed(lin("file_access", "scan", 130, parent="sh", binary=PY))        # watermark past the incident window: a closed version


def late_addition(pipe) -> None:
    pipe.feed(*scan(2.0, 2, step=0.01))                                        # inside the old window, arriving late: another closed version


def second_incident(pipe) -> None:
    pipe.feed(*lab("bin2", 500))                                               # a fresh detection after the window: a related incident


# ------------------------------------------------------------------ the L1 contract fixture through the real pipeline (T14)
def l1_events(shift_s: float = 0.0) -> list[HostEvent]:
    """``contracts/fixtures/linux_l1_events.jsonl``; ``shift_s`` puts its timestamps on an endpoint clock that is ahead."""
    events = []
    for line in (ROOT / "contracts" / "fixtures" / "linux_l1_events.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        data = json.loads(line)
        for key in [k for k in data if k.endswith("_utc")]:
            data[key] = format_utc(parse_utc(data[key]) + timedelta(seconds=shift_s))
        events.append(HostEvent.model_validate(data))
    return events


def l1_publish(shipped, store, shift_s: float = 0.0) -> list[dict]:
    """graph -> engine -> builder -> publisher over the L1 events. Returns the documents now pending in the store."""
    engine = RuleEngine(shipped, endpoint_id=ENDPOINT)
    graph = ProcessGraph()
    builder = IncidentBuilder(engine, os="linux", id_factory=store.new_incident_id)
    for event in l1_events(shift_s):
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
    Publisher(builder, store).publish()
    return [json.loads(row.document) for row in store.due(2**62, 50)]


# ------------------------------------------------------------------ harness M: tools/mock_server.py behind a TestClient
def load_mock_server():
    spec = importlib.util.spec_from_file_location("nexus_mock_server_for_tests", ROOT / "tools" / "mock_server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)              # type: ignore[union-attr]
    return module


def mock_client(module) -> httpx.Client:
    from starlette.testclient import TestClient
    module.STATE["incidents"].clear()
    return TestClient(module.app, base_url="http://testserver")


MOCK_BASE = "http://testserver/api/v1"
MOCK_TOKEN = "devtoken"


# ------------------------------------------------------------------ harness U: httpx.MockTransport
def answer(request: httpx.Request, status: str = "stored", **override) -> httpx.Response:
    body = json.loads(request.content)
    payload = {"status": status, "incident_id": body["incident_id"], "incident_version": body["incident_version"]}
    payload.update(override)
    return httpx.Response(200, json=payload)


def mock_transport_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# ------------------------------------------------------------------ harness S: a local stdlib HTTP fault-injection stub
class FaultStub:
    """A loopback ``http.server`` that decides each request with ``script(incident_id, version, call_number) -> action``.
    Actions: ``stored``/``duplicate``/``stale`` (200), an int HTTP status, ``("status", code, body_bytes)``, ``close``
    (abrupt close without a response), ``("sleep", seconds)`` (then 200 stored). Records every request."""

    def __init__(self, script: Callable[[str, int, int], object]) -> None:
        self.script = script
        self.requests: list[tuple[str, int, bytes, str]] = []      # (incident_id, version, body, Authorization)
        self._calls: dict[tuple[str, int], int] = {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence the stub
                return

            def do_POST(self):  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                doc = json.loads(body)
                key = (doc["incident_id"], doc["incident_version"])
                stub._calls[key] = stub._calls.get(key, 0) + 1
                stub.requests.append((key[0], key[1], body, self.headers.get("Authorization", "")))
                action = stub.script(key[0], key[1], stub._calls[key])
                if action == "close":
                    self.connection.close()
                    return
                if isinstance(action, tuple) and action[0] == "sleep":
                    threading.Event().wait(action[1])
                    action = "stored"
                if isinstance(action, str):
                    self._send(200, json.dumps({"status": action, "incident_id": key[0], "incident_version": key[1]}).encode())
                elif isinstance(action, tuple):
                    self._send(action[1], action[2])
                else:
                    self._send(int(action), b'{"error":"synthetic"}')

            def _send(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/api/v1"

    def __enter__(self) -> FaultStub:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
