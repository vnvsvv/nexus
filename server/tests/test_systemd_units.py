"""server/systemd: every NEXUS process has a unit with least privilege (R9)."""

from __future__ import annotations

from pathlib import Path

import pytest

UNITS = Path(__file__).resolve().parents[1] / "systemd"

# unit file -> (user, capabilities, python module or uvicorn factory in ExecStart)
EXPECTED = {
    "nexus-api.service": ("nexus", set(), "server.api:create_app"),
    "nexus-correlator.service": ("nexus", set(), "-m server.correlator"),
    "nexus-registry.service": (
        "nexus-registry",
        {"CAP_NET_ADMIN"},
        "-m server.registry",
    ),
    "nexus-flows@.service": (
        "nexus-flows",
        {"CAP_NET_RAW", "CAP_NET_ADMIN"},
        "-m server.flows --interface %i",
    ),
    "nexus-ti.service": ("nexus", set(), "-m server.ti"),
    "nexus-response.service": (
        "nexus-response",
        {"CAP_NET_ADMIN"},
        "-m server.response",
    ),
}


def _parse(path: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "[")):
            continue
        key, _, value = line.partition("=")
        out.setdefault(key.strip(), []).append(value.strip())
    return out


def test_every_unit_is_known() -> None:
    assert {p.name for p in UNITS.glob("*.service")} == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_unit_is_least_privilege(name: str) -> None:
    user, caps, exec_part = EXPECTED[name]
    u = _parse(UNITS / name)
    assert u["User"] == [user] and user != "root"
    assert u["Group"] == ["nexus"]
    bounding = set(u["CapabilityBoundingSet"][0].split())
    ambient = set(" ".join(u.get("AmbientCapabilities", [""])).split())
    assert bounding == caps and ambient == caps
    for key in ("NoNewPrivileges", "ProtectHome", "PrivateTmp", "RestrictNamespaces"):
        assert u[key] == ["true"], key
    assert u["ProtectSystem"] == ["strict"]
    assert u["Restart"] == ["on-failure"]
    assert u["WorkingDirectory"] == ["/opt/nexus/repo"]
    assert "/etc/nexus/nexus.env" in u["EnvironmentFile"]
    [cmd] = u["ExecStart"]
    assert cmd.startswith("/opt/nexus/venv/bin/") and exec_part in cmd
    assert not any(ch in cmd for ch in (";", "|", "&", "`"))  # no shell


def test_only_ti_loads_the_ti_keys() -> None:
    for name in EXPECTED:
        files = _parse(UNITS / name)["EnvironmentFile"]
        assert ("/etc/nexus/nexus-ti.env" in files) == (name == "nexus-ti.service")


def test_api_tls_and_host_come_from_the_env_file() -> None:
    [cmd] = _parse(UNITS / "nexus-api.service")["ExecStart"]
    for part in (
        "--host ${NEXUS_API_HOST}",
        "--port 8443",
        "--ssl-certfile ${NEXUS_TLS_CERT}",
        "--ssl-keyfile ${NEXUS_TLS_KEY}",
    ):
        assert part in cmd
    assert "0.0.0.0" not in cmd


def test_capture_unit_allows_packet_sockets_only_there() -> None:
    for name in EXPECTED:
        fams = _parse(UNITS / name)["RestrictAddressFamilies"][0].split()
        assert ("AF_PACKET" in fams) == (name == "nexus-flows@.service")


NEW_UNITS = (
    "nexus-api.service",
    "nexus-correlator.service",
    "nexus-registry.service",
    "nexus-flows@.service",
)


def test_api_fails_closed_without_host_or_tls() -> None:
    u = _parse(UNITS / "nexus-api.service")
    assert u["ExecStartPre"] == [
        "/usr/bin/test -n ${NEXUS_API_HOST}",
        "/usr/bin/test -r ${NEXUS_TLS_CERT}",
        "/usr/bin/test -r ${NEXUS_TLS_KEY}",
    ]
    text = (UNITS / "nexus-api.service").read_text()
    assert "chmod 400 /etc/nexus/pki/server.key" in text
    assert "chown nexus:nexus /etc/nexus/pki/server.key" in text
    assert "chmod 640" not in text


@pytest.mark.parametrize("name", NEW_UNITS)
def test_extra_hardening(name: str) -> None:
    u = _parse(UNITS / name)
    for key in (
        "ProtectClock",
        "ProtectHostname",
        "RestrictSUIDSGID",
        "RestrictRealtime",
    ):
        assert u[key] == ["true"], key
    assert u["UMask"] == ["0077"]


def test_rollback_comments_name_each_instance() -> None:
    for p in UNITS.glob("*.service"):
        assert "disable --now 'nexus-flows@*'" not in p.read_text(), p.name
