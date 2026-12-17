"""gen_cert.sh: self-signed lab cert (R3). Runs the real script with openssl."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "gen_cert.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="openssl missing"
)


def _run(out: Path, **env: str) -> subprocess.CompletedProcess[str]:
    full = {**os.environ, **env}
    return subprocess.run(
        ["bash", str(SCRIPT), str(out)],
        capture_output=True,
        text=True,
        env=full,
        check=False,
    )


def _x509(crt: Path, *args: str) -> str:
    return subprocess.run(
        ["openssl", "x509", "-in", str(crt), "-noout", *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def test_writes_key_cert_and_gitignore(tmp_path: Path) -> None:
    out = tmp_path / "pki"
    r = _run(out)
    assert r.returncode == 0, r.stderr
    key, crt = out / "server.key", out / "server.crt"
    assert key.stat().st_mode & 0o777 == 0o600
    assert out.stat().st_mode & 0o777 == 0o700
    assert (out / ".gitignore").read_text() == "*\n"
    assert "CN=nexus-server" in _x509(crt, "-subject").replace(" ", "")
    san = _x509(crt, "-ext", "subjectAltName")
    assert "DNS:nexus-server" in san and "IP Address:192.168.10.1" in san
    assert "SHA256 Fingerprint=" in r.stdout or "sha256 Fingerprint=" in r.stdout
    assert "PRIVATE KEY" not in r.stdout
    assert not list(out.glob("*.tmp"))


def test_validity_days_from_env(tmp_path: Path) -> None:
    out = tmp_path / "pki"
    assert _run(out, NEXUS_CERT_DAYS="2").returncode == 0
    crt = out / "server.crt"
    assert (
        subprocess.run(
            ["openssl", "x509", "-in", str(crt), "-noout", "-checkend", str(86400)],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )
    assert (
        subprocess.run(
            ["openssl", "x509", "-in", str(crt), "-noout", "-checkend", str(3 * 86400)],
            capture_output=True,
            check=False,
        ).returncode
        == 1
    )


def test_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    out = tmp_path / "pki"
    assert _run(out).returncode == 0
    first = (out / "server.crt").read_bytes()
    r = _run(out)
    assert r.returncode == 1 and "NEXUS_CERT_FORCE" in r.stderr
    assert (out / "server.crt").read_bytes() == first
    assert _run(out, NEXUS_CERT_FORCE="1").returncode == 0
    assert (out / "server.crt").read_bytes() != first


@pytest.mark.parametrize(
    "env",
    [
        {"NEXUS_CERT_DAYS": "0"},
        {"NEXUS_CERT_DAYS": "30; rm -rf /"},
        {"NEXUS_CERT_CN": "bad name"},
        {"NEXUS_CERT_SAN": "DNS:ok,URI:file:///etc/passwd"},
        {"NEXUS_CERT_SAN": "DNS:a b"},
    ],
)
def test_bad_input_is_refused_before_writing(
    tmp_path: Path, env: dict[str, str]
) -> None:
    out = tmp_path / "pki"
    r = _run(out, **env)
    assert r.returncode == 2
    assert not out.exists()
