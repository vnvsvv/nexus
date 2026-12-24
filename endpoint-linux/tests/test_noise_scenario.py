"""noise.sh writes a NOISE manifest in the noise.ps1 schema and stops at the requested time.

Synthetic: runs the real script for 1-2 seconds against a closed localhost port (no real network, no lab target).
Windows is not needed: the schema is read from the text of noise.ps1.
"""

import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import time
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "lab/scenarios/noise.sh"
PS1 = ROOT / "lab/scenarios/noise.ps1"
TIME_FORMAT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "curl", "python3", "date"))
    or subprocess.run(["date", "-u", "-d", "@1.5", "+%3N"], capture_output=True).stdout.strip() != b"500",
    reason="noise.sh needs bash, curl, python3 and GNU date",
)


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]  # released again: nothing listens on it


def environment(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {
        "PATH": os.environ["PATH"],
        "NEXUS_TARGET": "127.0.0.1",
        "NEXUS_PORT": str(closed_port()),
        "NEXUS_MANIFEST_DIR": str(tmp_path / "manifests"),
        "NEXUS_WORK_DIR": str(tmp_path / "work"),
        "NEXUS_ENDPOINT_ID": "test-endpoint-01",
        **extra,
    }


def seconds(manifest: dict) -> float:
    def parse(value: str) -> datetime:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    return (parse(manifest["end_utc"]) - parse(manifest["start_utc"])).total_seconds()


def manifests(tmp_path: Path) -> list[Path]:
    return sorted((tmp_path / "manifests").glob("NOISE-*.json"))


def ps1_names() -> tuple[list[str], list[str]]:
    """Field names of the manifest and of its counts, in the order noise.ps1 writes them."""
    text = PS1.read_text(encoding="utf-8")
    block = text.split("$manifest = [ordered]@{")[1].split("\n    }")[0]
    fields = re.findall(r"^\s+(\w+)\s+=", block, flags=re.M)
    counts = text.split("$counts = [ordered]@{")[1].split("}")[0]
    return fields, re.findall(r"(\w+)\s*=", counts)


def run_short(tmp_path: Path, run_seconds: int = 1) -> tuple[subprocess.CompletedProcess, dict, dict[str, str]]:
    env = environment(tmp_path, NEXUS_NOISE_SECONDS=str(run_seconds))
    done = subprocess.run(
        ["bash", str(SCRIPT), "1"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    files = manifests(tmp_path)
    assert len(files) == 1, done.stderr
    return done, json.loads(files[0].read_text(encoding="utf-8")), env


def test_syntax() -> None:
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)


def test_manifest_has_the_noise_ps1_schema(tmp_path: Path) -> None:
    done, manifest, env = run_short(tmp_path)
    assert done.returncode == 0, done.stderr
    fields, counts = ps1_names()
    assert fields[:2] == ["scenario", "endpoint_id"] and "counts" in fields
    assert list(manifest) == fields
    assert list(manifest["counts"]) == counts
    assert manifest["scenario"] == "NOISE"
    assert manifest["endpoint_id"] == "test-endpoint-01"
    assert manifest["expected_incidents"] == 0
    assert TIME_FORMAT.fullmatch(manifest["start_utc"])
    assert TIME_FORMAT.fullmatch(manifest["end_utc"])
    assert manifest["target"] == f"http://127.0.0.1:{env['NEXUS_PORT']}/"
    assert manifest["work_dir"] == str(tmp_path / "work")
    assert isinstance(manifest["root_pid"], int) and manifest["root_pid"] > 0
    assert manifest["root_binary"].startswith("/") and Path(manifest["root_binary"]).name == "bash"
    assert all(isinstance(value, int) for value in manifest["counts"].values())


def test_counts_match_the_closed_port(tmp_path: Path) -> None:
    _, manifest, _ = run_short(tmp_path)
    counts = manifest["counts"]
    assert counts["iterations"] >= 1
    for name in ("cmd", "python", "curl", "file_copy", "file_delete"):
        assert counts[name] == counts["iterations"]
    assert counts["dns"] == 0
    assert counts["http_ok"] == 0  # nothing listens on the port
    assert counts["http_fail"] == counts["iterations"]
    assert not list((tmp_path / "work").glob("noise-*"))  # the small copies are deleted again


def test_run_stops_at_the_requested_time(tmp_path: Path) -> None:
    # The shortest sleep is 2 s. Before the fix a 1-second run lasted at least 2 s plus the actions.
    started = time.monotonic()
    _, manifest, _ = run_short(tmp_path, run_seconds=1)
    assert time.monotonic() - started < 2.0
    assert 0 < seconds(manifest) <= 1.0 + 1.0  # requested time plus at most one action


def test_manifest_file_is_private_and_never_overwritten(tmp_path: Path) -> None:
    run_short(tmp_path)
    directory = tmp_path / "manifests"
    first = manifests(tmp_path)[0]
    assert re.fullmatch(r"NOISE-\d{4}-\d\d-\d\dT\d{6}\.\d{3}Z-\w+\.json", first.name)
    assert stat.S_IMODE(first.stat().st_mode) == 0o600
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700  # created by the script
    before = first.read_bytes()
    subprocess.run(
        ["bash", str(SCRIPT), "1"],
        env=environment(tmp_path, NEXUS_NOISE_SECONDS="1"),
        capture_output=True,
        timeout=60,
        check=True,
    )
    assert len(manifests(tmp_path)) == 2
    assert first.read_bytes() == before


def test_ctrl_c_still_writes_the_manifest(tmp_path: Path) -> None:
    process = subprocess.Popen(
        ["bash", str(SCRIPT), "1"],
        env=environment(tmp_path, NEXUS_NOISE_SECONDS="60"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    time.sleep(1.5)
    os.killpg(process.pid, signal.SIGINT)  # like Ctrl+C: the whole foreground group
    process.communicate(timeout=30)
    assert process.returncode == 130
    files = manifests(tmp_path)
    assert len(files) == 1
    manifest = json.loads(files[0].read_text(encoding="utf-8"))
    assert 0 < seconds(manifest) < 30
    assert manifest["counts"]["iterations"] >= 1


@pytest.mark.parametrize(
    "arguments, extra",
    [
        (["0"], {}),
        (["abc"], {}),
        (["1"], {"NEXUS_ENDPOINT_ID": "Bad Id"}),
        (["1"], {"NEXUS_PORT": "http"}),
        (["1"], {"NEXUS_NOISE_SECONDS": "x"}),
    ],
)
def test_bad_options_are_refused_and_write_nothing(tmp_path: Path, arguments: list[str], extra: dict[str, str]):
    done = subprocess.run(
        ["bash", str(SCRIPT), *arguments],
        env=environment(tmp_path, **extra),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 2
    assert not manifests(tmp_path)
