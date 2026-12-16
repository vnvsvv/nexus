"""T13: configuration, authentication and TLS (harness U plus a real TLS handshake on loopback). No outside network.

Certificates are throwaway files generated per test run with the ``openssl`` command line (skipped where it is absent); tokens
are SYNTHETIC strings."""
from __future__ import annotations

import logging
import os
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from a5_support import ENDPOINT, Clock, FaultStub, answer, fake_version, incident_id, mock_transport_client
from nexus_endpoint_core.config import AgentConfig, ConfigError, load_config, open_store, read_token_file
from nexus_endpoint_core.store import IncidentStore, StoreLimits
from nexus_endpoint_core.transport import Deliverer, build_client

TOKEN = "synthetic-token-7f3a9c"
CONFIG_LOG = "nexus_endpoint_core.config"


def environment(tmp_path: Path, **changes: str) -> dict[str, str]:
    env = {"NEXUS_ENDPOINT_ID": ENDPOINT, "NEXUS_SERVER_URL": "https://nexus-server:8443/api/v1",
           "NEXUS_STORE_PATH": str(tmp_path / "outbox.db"), "NEXUS_ENDPOINT_TOKEN": TOKEN}
    env.update(changes)
    return {k: v for k, v in env.items() if v is not None}


def load(tmp_path: Path, **changes: str) -> AgentConfig:
    return load_config(environment(tmp_path, **changes), os_name="linux")


# ------------------------------------------------------------------ the environment mapping
def test_defaults_are_https_verified_dry_run_and_no_export(tmp_path):
    config = load(tmp_path)
    assert (config.endpoint_id, config.os_name, config.token) == (ENDPOINT, "linux", TOKEN)
    assert config.ca_bundle is None and config.export_dir is None
    assert config.allow_insecure_http is False and config.requeue_quarantined is False and config.dry_run is True
    assert config.limits == StoreLimits()
    assert TOKEN not in repr(config)


def test_every_store_setting_and_flag_is_mapped(tmp_path):
    config = load(tmp_path, NEXUS_STORE_MAX_ROWS="11", NEXUS_STORE_MAX_PENDING_ROWS="12", NEXUS_STORE_MAX_LOGICAL_BYTES="13000",
                  NEXUS_STORE_MAX_PENDING_BYTES="14000", NEXUS_STORE_MAX_DOCUMENT_BYTES="1500", NEXUS_STORE_KEEP_DELIVERED_S="60",
                  NEXUS_STORE_KEEP_REJECTED_ROWS="0", NEXUS_EXPORT_DIR=str(tmp_path / "out"),
                  NEXUS_REQUEUE_QUARANTINED_ON_START="1", NEXUS_DRY_RUN="false")
    assert config.limits == StoreLimits(max_rows=11, max_pending_rows=12, max_logical_bytes=13000, max_pending_bytes=14000,
                                        max_document_bytes=1500, keep_delivered_s=60, keep_rejected_rows=0)
    assert config.export_dir == tmp_path / "out" and config.requeue_quarantined is True and config.dry_run is False
    with open_store(config) as store:
        assert (store.path, store.endpoint_id, store.limits, store.export_dir) == (config.store_path, ENDPOINT, config.limits,
                                                                                   config.export_dir)


def test_requeue_on_start_returns_quarantined_rows_to_pending(tmp_path):
    with IncidentStore.open(tmp_path / "outbox.db", endpoint_id=ENDPOINT) as store:
        store.persist([fake_version()])
        store._conn.execute("UPDATE incident_version SET state='quarantined'")      # SYNTHETIC: skip the 30-answer streak
    with open_store(load(tmp_path)) as store:
        assert store.stats().quarantined == 1
    with open_store(load(tmp_path, NEXUS_REQUEUE_QUARANTINED_ON_START="1")) as store:
        assert (store.stats().quarantined, store.stats().pending) == (0, 1)


@pytest.mark.parametrize("name", ["NEXUS_ENDPOINT_ID", "NEXUS_SERVER_URL", "NEXUS_STORE_PATH"])
def test_a_required_setting_missing_or_empty_is_refused(tmp_path, name):
    for value in (None, "", "   "):
        with pytest.raises(ConfigError, match=name):
            load(tmp_path, **{name: value})


@pytest.mark.parametrize("name, value", [
    ("NEXUS_ENDPOINT_ID", "Linux VM"), ("NEXUS_STORE_MAX_ROWS", "lots"), ("NEXUS_STORE_MAX_ROWS", "0"),
    ("NEXUS_STORE_KEEP_REJECTED_ROWS", "-1"), ("NEXUS_STORE_MAX_ROW", "5"), ("NEXUS_ALLOW_INSECURE_HTTP", "maybe"),
    ("NEXUS_REQUEUE_QUARANTINED_ON_START", "2"), ("NEXUS_DRY_RUN", "nope")])
def test_a_malformed_setting_is_refused_not_ignored(tmp_path, name, value):
    with pytest.raises(ConfigError):
        load(tmp_path, **{name: value})


# ------------------------------------------------------------------ the server URL
def test_plain_http_is_refused_without_the_flag_and_warns_with_it(tmp_path, caplog):
    url = "http://127.0.0.1:8000/api/v1"
    for flag in (None, "0"):
        with pytest.raises(ConfigError, match="NEXUS_ALLOW_INSECURE_HTTP"):
            load(tmp_path, NEXUS_SERVER_URL=url, NEXUS_ALLOW_INSECURE_HTTP=flag)
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOG):
        assert load(tmp_path, NEXUS_SERVER_URL=url, NEXUS_ALLOW_INSECURE_HTTP="1").server_url == url
    assert any("INSECURE" in r.getMessage() for r in caplog.records)
    assert TOKEN not in caplog.text


def test_a_hand_built_config_cannot_skip_the_flag(tmp_path):
    with pytest.raises(ConfigError):
        AgentConfig(ENDPOINT, "linux", "http://10.0.0.5:8443/api/v1", TOKEN, tmp_path / "o.db")


@pytest.mark.parametrize("url", [
    "nexus-server:8443/api/v1", "ftp://nexus-server/api/v1", "https:///api/v1", "https://user:hunter2@nexus-server/api/v1",
    "https://nexus-server/api/v1?token=hunter2", "https://nexus-server/api/v1#x", "https://nexus-server:notaport/api/v1",
    "https://nexus-server:8443", "https://nexus-server:8443/api/v2"])
def test_a_bad_url_is_refused_without_quoting_it(tmp_path, url):
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, NEXUS_SERVER_URL=url)
    assert "hunter2" not in str(caught.value) and "nexus-server" not in str(caught.value)


@pytest.mark.parametrize("url", ["https://nexus-server/api/v1", "https://nexus-server:8443/api/v1/",
                                 "https://[fd00::1]:8443/api/v1", "https://gw/nexus/api/v1"])
def test_good_urls(tmp_path, url):
    assert load(tmp_path, NEXUS_SERVER_URL=url).server_url == url


# ------------------------------------------------------------------ the token
def token_file(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "endpoint.token"
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def test_the_token_file_is_preferred_and_trailing_newline_is_removed(tmp_path, caplog):
    path = token_file(tmp_path, b"from-the-file\r\n")
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOG):
        config = load(tmp_path, NEXUS_ENDPOINT_TOKEN_FILE=str(path))
    assert config.token == "from-the-file"
    assert any("is ignored" in r.getMessage() for r in caplog.records)
    assert "from-the-file" not in caplog.text and TOKEN not in caplog.text


@pytest.mark.parametrize("content", [b"", b"  \n", b"two words", b"one\ntwo", "abé".encode(), "tok".encode("utf-16"),
                                     b"x" * 5000])
def test_an_unusable_token_file_is_refused_and_never_falls_back_to_the_variable(tmp_path, content):
    path = token_file(tmp_path, content)
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, NEXUS_ENDPOINT_TOKEN_FILE=str(path))
    assert "two words" not in str(caught.value) and TOKEN not in str(caught.value)


def test_a_missing_token_file_or_a_directory_is_refused(tmp_path):
    for path in (tmp_path / "absent", tmp_path):
        with pytest.raises(ConfigError, match="NEXUS_ENDPOINT_TOKEN_FILE"):
            load(tmp_path, NEXUS_ENDPOINT_TOKEN_FILE=str(path))


def test_no_token_at_all_is_refused_and_the_old_name_is_pointed_out(tmp_path):
    with pytest.raises(ConfigError, match="NEXUS_ENDPOINT_TOKEN_FILE"):
        load(tmp_path, NEXUS_ENDPOINT_TOKEN=None)
    with pytest.raises(ConfigError, match="NEXUS_TOKEN is not read") as caught:
        load(tmp_path, NEXUS_ENDPOINT_TOKEN=None, NEXUS_TOKEN="old-secret")
    assert "old-secret" not in str(caught.value)


def test_a_token_that_could_break_the_header_is_refused(tmp_path):
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, NEXUS_ENDPOINT_TOKEN="abc\r\nX-Injected: 1")
    assert "Injected" not in str(caught.value)


@pytest.mark.parametrize("bits", [0o040, 0o004, 0o020, 0o002, 0o010, 0o044])
def test_a_token_file_that_group_or_others_can_access_is_refused(tmp_path, caplog, monkeypatch, bits):
    path = token_file(tmp_path, b"file-token")
    real = os.stat

    def loose(target, *args, **kwargs):                       # SYNTHETIC mode bits: the same on every host
        info = list(real(target, *args, **kwargs))
        info[0] = (info[0] & ~0o077) | bits
        return os.stat_result(info)

    monkeypatch.setattr(os, "stat", loose)
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOG):
        with pytest.raises(ConfigError, match="group or other") as caught:
            read_token_file(path, posix=True)
    assert "file-token" not in str(caught.value) and str(path) not in str(caught.value)
    assert "file-token" not in caplog.text
    assert read_token_file(path, posix=False) == "file-token"         # Windows: mode bits mean nothing


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_real_posix_permissions(tmp_path):
    path = token_file(tmp_path, b"file-token")
    for mode in (0o600, 0o400):
        path.chmod(mode)
        assert read_token_file(path) == "file-token"
    for mode in (0o640, 0o604):
        path.chmod(mode)
        with pytest.raises(ConfigError, match="group or other"):
            load(tmp_path, NEXUS_ENDPOINT_TOKEN_FILE=str(path))       # no fallback to NEXUS_ENDPOINT_TOKEN


# ------------------------------------------------------------------ the client
def test_the_client_verifies_certificates_and_names_and_follows_nothing(tmp_path, monkeypatch):
    given: dict = {}
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: given.update(kwargs) or real(**kwargs))
    with build_client(load(tmp_path)) as client:
        context = given["verify"]
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
        assert client.follow_redirects is False and client.trust_env is False
        assert (client.timeout.connect, client.timeout.read) == (3.0, 10.0)


def test_a_bad_ca_bundle_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="NEXUS_CA_BUNDLE"):
        load(tmp_path, NEXUS_CA_BUNDLE=str(tmp_path / "absent.pem"))
    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not a certificate")
    with pytest.raises(ConfigError, match="NEXUS_CA_BUNDLE"):
        build_client(load(tmp_path, NEXUS_CA_BUNDLE=str(garbage)))


def test_redirects_are_not_followed(tmp_path):
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(307, headers={"Location": "https://elsewhere.invalid/api/v1/incidents"})

    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        store.persist([fake_version()])
        result = Deliverer(store, mock_transport_client(handler), "https://testserver/api/v1", TOKEN).tick()
        assert result.transient == 1 and result.delivered == 0
    assert seen == ["https://testserver/api/v1/incidents"]                 # the token went nowhere else


def test_the_token_is_in_no_log_and_in_no_store_file(tmp_path, caplog):
    stub = FaultStub(lambda iid, version, n: {1: 401, 2: 500, 3: 400}.get(int(iid[-1]), "stored"))
    config = load(tmp_path, NEXUS_SERVER_URL=stub.base_url, NEXUS_ALLOW_INSECURE_HTTP="1", NEXUS_EXPORT_DIR=str(tmp_path / "out"))
    clock = Clock()
    with caplog.at_level(logging.DEBUG), stub, open_store(config) as store, build_client(config) as client:
        store.persist([fake_version(incident_id(n)) for n in (1, 2, 3, 4)])
        deliverer = Deliverer(store, client, config.server_url, config.token, clock_ms=clock)
        for _ in range(4):
            deliverer.tick()
            clock.advance(61)
        store.export_versions(tmp_path / "out")
        assert repr(deliverer).count(TOKEN) == 0
        assert all(sent == f"Bearer {TOKEN}" for *_, sent in stub.requests) and stub.requests
    assert TOKEN not in caplog.text
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert TOKEN.encode() not in path.read_bytes(), path.name


# ------------------------------------------------------------------ real TLS handshakes on loopback
def certificate(directory: Path, name: str, san: str) -> tuple[Path, Path]:
    """The README's lab command: one self-signed server certificate with a subject alternative name."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command line on this host")
    crt, key = directory / f"{name}.crt", directory / f"{name}.key"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key), "-out", str(crt),
                    "-subj", "/CN=nexus-server", "-addext", f"subjectAltName={san}"], check=True, capture_output=True, timeout=60)
    return crt, key


class Server:
    """A loopback HTTP(S) server that answers every POST with ``stored`` and records what reached it."""

    def __init__(self, cert: tuple[Path, Path] | None) -> None:
        self.authorizations: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.authorizations.append(self.headers.get("Authorization", ""))
                response = answer(httpx.Request("POST", "http://x", content=body))
                self.send_response(200)
                self.send_header("Content-Length", str(len(response.content)))
                self.end_headers()
                self.wfile.write(response.content)

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):      # refused handshakes are the point of the test
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        if cert is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*cert)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}/api/v1"

    def __enter__(self) -> Server:
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def deliver_once(tmp_path: Path, url: str, ca_bundle: Path | None):
    config = load(tmp_path, NEXUS_SERVER_URL=url, NEXUS_CA_BUNDLE=str(ca_bundle) if ca_bundle else None)
    with open_store(config) as store, build_client(config) as client:
        store.persist([fake_version()])
        deliverer = Deliverer(store, client, config.server_url, config.token)
        result = deliverer.tick()
        row = store._conn.execute("SELECT state, attempts FROM incident_version").fetchone()
        return result, deliverer.paused_until_ms, tuple(row)


def test_a_trusted_certificate_with_the_right_name_delivers(tmp_path):
    cert = certificate(tmp_path, "good", "IP:127.0.0.1")
    with Server(cert) as server:
        result, paused_until, row = deliver_once(tmp_path, server.url, cert[0])
    assert result.stored == 1 and result.paused is False and paused_until == 0
    assert server.authorizations == [f"Bearer {TOKEN}"]


@pytest.mark.parametrize("case", ["untrusted_issuer", "wrong_name", "plain_http_server"])
def test_a_tls_failure_is_a_global_pause_with_no_attempt_and_no_downgrade(tmp_path, case, caplog):
    trusted = certificate(tmp_path, "trusted", "IP:127.0.0.1")
    if case == "untrusted_issuer":
        served, bundle = certificate(tmp_path, "other", "IP:127.0.0.1"), trusted[0]
    elif case == "wrong_name":
        served = certificate(tmp_path, "named", "DNS:not-this-host.invalid")
        bundle = served[0]                                      # trusted, but for another name
    else:
        served, bundle = None, trusted[0]
    with Server(served) as server, caplog.at_level(logging.WARNING):
        result, paused_until, row = deliver_once(tmp_path, server.url, bundle)
    assert result.paused is True and result.delivered == 0 and paused_until > 0
    assert row == ("pending", 0)                                # nothing consumed: a configuration problem, not the row's
    assert server.authorizations == []                          # the token never reached an unverified or plain peer
    assert "tls_error" in caplog.text and TOKEN not in caplog.text
