"""Tests for server/ti.py (R7): parsers, indicator extraction, VirusTotal, enrichment.

Pure tests run everywhere. DB tests need NEXUS_TEST_DB_URL (database name containing
"test"). Acceptance (docs/02 section 7 step 6): the L1 incident gets the lab-test
enrichment for 192.168.20.10:8443, and the assembled view validates.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import shutil
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
from conftest import ROOT, TEST_DB_URL, load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from nexus_contracts import (
    Enrichment,
    Incident,
    ServerIncidentView,
    validate_against_schema,
)
from server import db, ti
from server.api import create_app, hash_token
from server.config import Settings

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
LAB_FILE = ROOT / "lab" / "ti" / "lab-indicators.csv"
CFG = ti.TiConfig(lab_file=LAB_FILE)
DASH = "dashtoken"
LIN = "linux-token"
INC = "/api/v1/incidents"
H = {"Authorization": f"Bearer {DASH}"}
HL = {"Authorization": f"Bearer {LIN}"}
A = "a" * 64
B = "b" * 64

MB_CSV = f"""################################################################
# MalwareBazaar Malware Samples (recent additions)                #
################################################################
#
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
"2026-12-08 10:00:01", "{B}", "{"1" * 32}", "{"2" * 40}", "abuse_ch", "x.exe", "exe", "application/x-dosexec", "AgentTesla", "n/a", "n/a", "n/a", "n/a", "n/a"
"2026-12-08 10:00:02", "NOT-A-HASH", "{"3" * 32}", "{"4" * 40}", "abuse_ch", "y.exe", "exe", "application/x-dosexec", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"
"2026-12-08 10:00:03", "{"C" * 64}", "{"5" * 32}", "{"6" * 40}", "abuse_ch", "z.dll", "dll", "application/x-dosexec", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"
# Number of entries: 3
"""

FEODO_CSV = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)          #
################################################################
#
# "first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2026-11-01 08:00:00","203.0.113.7","443","online","2026-12-08","QakBot"
"2026-11-02 08:00:00","999.1.1.1","443","online","2026-12-08","Emotet"
"2026-11-03 08:00:00","198.51.100.9","8080","offline","2026-12-01","Pikabot"
# END 2 entries
"""

URLHAUS_CSV = """################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs)           #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-12-08 09:00:00","http://evil.example.com/a.exe","online","2026-12-08","malware_download","exe,Mozi","https://urlhaus.abuse.ch/url/1/","r"
"2","2026-12-08 09:01:00","http://EVIL.example.com/b.exe","offline","2026-12-07","malware_download","AgentTesla","https://urlhaus.abuse.ch/url/2/","r"
"3","2026-12-08 09:02:00","http://192.0.2.44:8080/i","online","2026-12-08","malware_download","elf","https://urlhaus.abuse.ch/url/3/","r"
"4","2026-12-08 09:03:00","not a url","online","","malware_download","","",""
"""


def lines(text: str) -> list[str]:
    return text.splitlines(keepends=True)


def l1() -> dict[str, Any]:
    return load_fixture("incident_linux_l1.json")


# ---------------------------------------------------------------- normalization


def test_normalizers() -> None:
    assert ti.norm_sha256(" " + EICAR.upper() + " ") == EICAR
    assert ti.norm_sha256("abc") is None
    assert ti.norm_ip("192.168.020.10") is None  # leading zeros are ambiguous
    assert ti.norm_ip("2001:DB8::1") == "2001:db8::1"
    assert ti.norm_ip_port("192.168.20.10:8443") == "192.168.20.10:8443"
    assert ti.norm_ip_port("[2001:db8::1]:443") == "[2001:db8::1]:443"
    assert ti.norm_ip_port("2001:db8::1:443") is None
    assert ti.norm_ip_port("192.168.20.10:70000") is None
    assert ti.norm_domain("Evil.Example.COM.") == "evil.example.com"
    assert ti.norm_domain("10.0.0.1") is None
    assert ti.norm_domain("not a domain") is None


# ---------------------------------------------------------------- parsers


def test_parse_lab_file_from_repo() -> None:
    rows = list(ti.parse_lab(LAB_FILE.read_text().splitlines()))
    assert ("ip_port", "192.168.20.10:8443") in [(r.type, r.value) for r in rows]
    assert ("sha256", EICAR) in [(r.type, r.value) for r in rows]
    for r in rows:
        assert r.tags[0] == "lab-test"
    l1_row = next(r for r in rows if r.value == "192.168.20.10:8443")
    assert l1_row.tags == ("lab-test", "scenario-l1")


def test_parse_lab_rejects_bad_rows_and_adds_tag() -> None:
    text = "type,value,tags\nip,10.0.0.5,mine\nurl,http://x,lab-test\nip_port,1.2.3.4,x\nsha256,zz,x\n"
    rows = list(ti.parse_lab(text.splitlines()))
    assert [(r.type, r.value, r.tags) for r in rows] == [
        ("ip", "10.0.0.5", ("lab-test", "mine"))
    ]


def test_parse_malwarebazaar_csv_with_commented_header() -> None:
    rows = list(ti.parse_malwarebazaar(lines(MB_CSV)))
    assert [r.value for r in rows] == [B, "c" * 64]
    assert rows[0].tags == ("AgentTesla", "exe")
    assert rows[0].raw["signature"] == "AgentTesla"
    assert "signature" not in rows[1].raw  # n/a dropped


def test_parse_malwarebazaar_plain_list_and_headerless() -> None:
    txt = f"# sha256 list\n{EICAR}\n\nnot-a-hash\n{B.upper()}\n"
    assert [r.value for r in ti.parse_malwarebazaar(lines(txt))] == [EICAR, B]
    no_header = "\n".join(ln for ln in MB_CSV.splitlines() if not ln.startswith("#"))
    rows = list(ti.parse_malwarebazaar(lines(no_header)))
    assert [r.value for r in rows] == [B, "c" * 64]
    assert rows[0].tags == ("AgentTesla", "exe")  # documented column order


def test_parse_feodo() -> None:
    rows = list(ti.parse_feodo(lines(FEODO_CSV)))
    assert [(r.type, r.value) for r in rows] == [
        ("ip", "203.0.113.7"),
        ("ip", "198.51.100.9"),
    ]
    assert rows[0].tags == ("QakBot", "botnet-c2")
    assert rows[0].raw == {
        "dst_port": "443",
        "c2_status": "online",
        "last_online": "2026-12-08",
        "malware": "QakBot",
    }


def test_parse_urlhaus_folds_urls_per_host() -> None:
    rows = {(r.type, r.value): r for r in ti.parse_urlhaus(lines(URLHAUS_CSV))}
    assert set(rows) == {("domain", "evil.example.com"), ("ip", "192.0.2.44")}
    evil = rows[("domain", "evil.example.com")]
    assert evil.raw["urls"] == 2 and evil.raw["online_urls"] == 1
    assert evil.tags == ("malware_download", "exe", "Mozi", "AgentTesla")


def test_open_feed_file_reads_zip(tmp_path: Path) -> None:
    path = tmp_path / "export.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("full.csv", MB_CSV)
    with ti.open_feed_file(path) as text:
        assert [r.value for r in ti.parse_malwarebazaar(text)] == [B, "c" * 64]


# ---------------------------------------------------------------- extraction


def test_extract_indicators_l1() -> None:
    inc = Incident.model_validate(l1())
    got = ti.extract_indicators(inc)
    hashes = [v for k, v in got if k == "sha256"]
    assert hashes == ["a" * 64, "b" * 64, "c" * 64, "d" * 64]
    assert ("ip_port", "192.168.20.10:8443") in got
    assert ("ip", "192.168.20.10") in got
    assert len(got) == len(set(got))
    assert not any(v.startswith("192.168.10.10") for _, v in got)  # never our own side


def test_extract_inbound_dns_and_loopback() -> None:
    doc = l1()
    conn = copy.deepcopy(doc["connections"][0])
    conn.update(
        connection_id="conn-in",
        direction="inbound",
        src_ip="203.0.113.7",
        src_port=50123,
        dst_ip="192.168.10.10",
        dst_port=22,
    )
    loop = copy.deepcopy(doc["connections"][0])
    loop.update(connection_id="conn-lo", dst_ip="127.0.0.1", dst_port=631)
    doc["connections"] += [conn, loop]
    ev = copy.deepcopy(doc["evidence"][0])
    ev["event_id"] = "ev-dns"
    ev["event"]["event_id"] = "ev-dns"
    ev["event"]["event_type"] = "dns_query"
    ev["event"]["dns"] = {"query": "Evil.Example.com.", "answers": []}
    doc["evidence"].append(ev)
    got = ti.extract_indicators(Incident.model_validate(doc))
    assert ("ip", "203.0.113.7") in got
    assert not any(v.startswith("203.0.113.7:") for _, v in got)  # ephemeral port
    assert not any("127.0.0.1" in v for _, v in got)
    assert got[-1] == ("domain", "evil.example.com")


# ---------------------------------------------------------------- VirusTotal


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_token_bucket_four_per_minute() -> None:
    clock = Clock()
    b = ti.TokenBucket(4, clock)
    assert [b.take() for _ in range(5)] == [True, True, True, True, False]
    assert b.wait_s() == pytest.approx(15.0)
    clock.t += 15
    assert b.take() and not b.take()


def vt_body(
    malicious: int, suspicious: int = 0, undetected: int = 60
) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": 0,
                    "timeout": 1,
                },
                "popular_threat_classification": {
                    "suggested_threat_label": "eicar/test"
                },
                "meaningful_name": "eicar.com",
                "last_analysis_date": 1765000000,
            }
        }
    }


@pytest.mark.parametrize(
    "mal,sus,und,verdict",
    [
        (60, 0, 5, "malicious"),
        (3, 0, 60, "malicious"),
        (2, 0, 60, "suspicious"),
        (0, 1, 60, "suspicious"),
        (0, 0, 60, "clean"),
        (0, 0, 0, "unknown"),
    ],
)
def test_vt_verdict(mal: int, sus: int, und: int, verdict: str) -> None:
    assert ti.vt_verdict(ti.vt_summary(EICAR, 200, vt_body(mal, sus, und))) == verdict


def test_vt_summary_and_enrichment_validate() -> None:
    s = ti.vt_summary(EICAR, 200, vt_body(62))
    assert s == {
        "found": True,
        "malicious": 62,
        "suspicious": 0,
        "undetected": 60,
        "harmless": 0,
        "engines": 122,
        "label": "eicar/test",
        "name": "eicar.com",
        "last_analysis_utc": "2025-12-06T05:46:40.000Z",
    }
    e = ti.vt_enrichment(EICAR, s, NOW)
    assert e.verdict == "malicious" and e.tags == ["eicar/test"]
    assert e.detail["link"].endswith(EICAR)
    assert ti.vt_summary(EICAR, 404, None) == {"found": False}


def vt_client(handler: Any) -> tuple[ti.VirusTotal, Clock]:
    clock = Clock()
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return ti.VirusTotal("k", client, per_minute=4, clock=clock), clock


def test_virustotal_client_paths() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        sha = req.url.path.rsplit("/", 1)[1]
        if sha == EICAR:
            return httpx.Response(200, json=vt_body(62))
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    vt, _ = vt_client(handler)
    assert ti.vt_verdict(vt.lookup(EICAR)) == "malicious"
    assert vt.lookup(A) == {"found": False}
    assert seen[0].headers["x-apikey"] == "k"
    assert str(seen[0].url) == f"https://www.virustotal.com/api/v3/files/{EICAR}"


def test_virustotal_429_blocks_a_minute_and_401_raises() -> None:
    vt, clock = vt_client(lambda req: httpx.Response(429))
    with pytest.raises(ti.VtRateLimited):
        vt.lookup(EICAR)
    assert vt.lookup(EICAR) is None  # blocked, no request
    assert vt.ready_in() == pytest.approx(60)
    clock.t += 61
    with pytest.raises(ti.VtRateLimited):
        vt.lookup(EICAR)
    vt, _ = vt_client(lambda req: httpx.Response(401))
    with pytest.raises(ti.VtAuthError):
        vt.lookup(EICAR)


def test_virustotal_bucket_stops_fifth_call() -> None:
    calls = []
    vt, _ = vt_client(lambda req: calls.append(1) or httpx.Response(404))
    results = [vt.lookup(A) for _ in range(5)]
    assert results[-1] is None and len(calls) == 4


# ---------------------------------------------------------------- build_enrichment


class Row:
    def __init__(self, type: str, value: str, source: str, tags: list[str], raw: dict):
        self.type, self.value, self.source, self.tags, self.raw = (
            type,
            value,
            source,
            tags,
            raw,
        )


def test_build_enrichment_rules() -> None:
    inds = [
        ("sha256", A),
        ("sha256", EICAR),
        ("sha256", B),
        ("ip_port", "192.168.20.10:8443"),
        ("ip", "192.168.20.10"),
    ]
    hits = {
        ("ip_port", "192.168.20.10:8443"): Row(
            "ip_port",
            "192.168.20.10:8443",
            ti.SOURCE_LAB,
            ["lab-test", "scenario-l1"],
            {},
        ),
        ("sha256", EICAR): Row(
            "sha256", EICAR, ti.SOURCE_LAB, ["lab-test", "eicar"], {}
        ),
    }
    vt_cache = {
        EICAR: (ti.vt_summary(EICAR, 200, vt_body(62)), NOW),
        B: ({"found": False}, NOW),
    }
    out = ti.build_enrichment(inds, hits, vt_cache, "queued", NOW)
    got = [(e.indicator_type, e.value, e.source, e.verdict) for e in out]
    assert got == [
        ("sha256", EICAR, "virustotal", "malicious"),
        ("sha256", EICAR, "lab-indicators", "lab-test"),
        ("ip_port", "192.168.20.10:8443", "lab-indicators", "lab-test"),
        ("sha256", A, "local-ti", "unknown"),  # nothing knows it: one honest row
        ("sha256", B, "virustotal", "unknown"),  # VT 404 replaces the local-ti row
    ]
    assert out[3].detail == {"virustotal": "queued"}
    for e in out:
        Enrichment.model_validate(e.model_dump(exclude_none=True))
    # no row for an IP nothing knows (no noise on private lab addresses)
    assert ("ip", "192.168.20.10") not in [(e.indicator_type, e.value) for e in out]


# ---------------------------------------------------------------- config


def test_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NEXUS_ABUSECH_AUTH_KEY", "abc")
    monkeypatch.setenv("NEXUS_TI_URLHAUS_URL", "off")
    monkeypatch.setenv("NEXUS_TI_REFRESH_HOURS", "0.5")
    cfg = ti.TiConfig.from_env()
    assert cfg.abusech_auth_key == "abc" and cfg.vt_api_key is None
    assert [f.source for f in cfg.feeds()] == ["malwarebazaar", "feodotracker"]
    assert cfg.refresh_hours == 0.5
    monkeypatch.setenv("NEXUS_VT_DAILY_CAP", "0")
    with pytest.raises(RuntimeError):
        ti.TiConfig.from_env()


def test_redact() -> None:
    assert ti.redact("https://x/v2/files/exports/SECRET/recent.csv", "SECRET") == (
        "https://x/v2/files/exports/***/recent.csv"
    )


# ================================================================ database tests


@pytest.fixture()
def client(engine) -> TestClient:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert(),
            [
                {
                    "endpoint_id": "linux-vm-01",
                    "os": "linux",
                    "token_hash": hash_token(LIN),
                }
            ],
        )
    return TestClient(
        create_app(engine, Settings(db_url="unused", dashboard_token=DASH))
    )


def post(client: TestClient, doc: dict[str, Any]) -> None:
    r = client.post(INC, json=doc, headers=HL)
    assert r.status_code == 200, r.text


def view(client: TestClient) -> dict[str, Any]:
    r = client.get(f"{INC}/{l1()['incident_id']}", headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def load_lab(engine) -> None:
    ti.import_file(engine, ti.SOURCE_LAB, LAB_FILE, CFG, now=NOW)


def write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text)
    return p


@requires_db
def test_check_schema(engine) -> None:
    ti.check_schema(engine)


@requires_db
def test_create_all_adds_last_seen_to_old_table(engine) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE ti_indicators DROP COLUMN last_seen")
    with pytest.raises(RuntimeError, match="init-db"):
        ti.check_schema(engine)
    db.create_all(engine)
    db.create_all(engine)  # idempotent
    ti.check_schema(engine)


@requires_db
def test_l1_acceptance_lab_test_enrichment(client, engine) -> None:
    """docs/02 section 7 step 6: dst 192.168.20.10:8443 carries the lab-test tag."""
    load_lab(engine)
    post(client, l1())
    assert view(client)["server"]["enrichment"] == []  # not enriched yet
    counts = ti.sweep(engine, now=NOW, vt_state="disabled")
    assert counts == {"enriched": 1}

    v = view(client)
    assert validate_against_schema("server_incident_view", v) == []
    ServerIncidentView.model_validate(v)
    enr = v["server"]["enrichment"]
    fx = load_fixture("server_incident_view_linux_l1.json")["server"]["enrichment"][0]
    lab = enr[0]
    assert {
        k: lab[k]
        for k in ("indicator_type", "value", "source", "verdict", "tags", "detail")
    } == {
        k: fx[k]
        for k in ("indicator_type", "value", "source", "verdict", "tags", "detail")
    }
    unknown = [e for e in enr if e["verdict"] == "unknown"]
    assert [e["value"] for e in unknown] == [c * 64 for c in "abcd"]
    assert all(
        e["source"] == "local-ti" and e["detail"] == {"virustotal": "disabled"}
        for e in unknown
    )
    assert ti.sweep(engine, now=NOW, vt_state="disabled") == {}  # marker: done once


@requires_db
def test_enrich_is_idempotent_and_follows_new_version(client, engine) -> None:
    load_lab(engine)
    post(client, l1())
    ti.sweep(engine, now=NOW, vt_state="disabled")
    with engine.connect() as conn:
        first = conn.execute(
            select(func.count()).select_from(db.incident_enrichment)
        ).scalar_one()

    # running the same item again replaces, never duplicates
    class It:
        endpoint_id, incident_id, incident_version = (
            "linux-vm-01",
            l1()["incident_id"],
            1,
        )

    ti.enrich_item(engine, It, now=NOW, vt_state="disabled")
    with engine.connect() as conn:
        again = conn.execute(
            select(func.count()).select_from(db.incident_enrichment)
        ).scalar_one()
    assert again == first == 5

    v2 = l1()
    v2["incident_version"] = 2
    for p in v2["process_nodes"]:
        p["sha256"] = None
    for e in v2["evidence"]:
        e["event"].pop("sha256", None)
    post(client, v2)
    assert ti.sweep(engine, now=NOW, vt_state="disabled") == {"enriched": 1}
    enr = view(client)["server"]["enrichment"]
    assert [(e["indicator_type"], e["verdict"]) for e in enr] == [
        ("ip_port", "lab-test")
    ]
    with engine.connect() as conn:
        versions = set(
            conn.execute(select(db.incident_enrichment.c.incident_version)).scalars()
        )
    assert versions == {2}  # old version rows dropped


@requires_db
def test_stale_item_is_skipped(client, engine) -> None:
    post(client, l1())

    class Old:
        endpoint_id, incident_id, incident_version = (
            "linux-vm-01",
            l1()["incident_id"],
            0,
        )

    assert ti.enrich_item(engine, Old, now=NOW, vt_state="disabled") is None


@requires_db
def test_feed_hit_and_lab_row_is_never_taken_over(client, engine, tmp_path) -> None:
    load_lab(engine)
    doc = l1()
    doc["process_nodes"][0]["sha256"] = EICAR
    mb = MB_CSV.replace(B, EICAR)  # the feed also lists EICAR
    ti.import_file(
        engine, ti.SOURCE_MALWAREBAZAAR, write(tmp_path, "mb.csv", mb), CFG, now=NOW
    )
    with engine.connect() as conn:
        src = conn.execute(
            select(db.ti_indicators.c.source).where(db.ti_indicators.c.value == EICAR)
        ).scalar_one()
    assert src == ti.SOURCE_LAB

    doc["process_nodes"][1]["sha256"] = "c" * 64  # in the MalwareBazaar sample
    post(client, doc)
    ti.sweep(engine, now=NOW, vt_state="disabled")
    enr = view(client)["server"]["enrichment"]
    first = enr[0]
    assert (first["value"], first["source"], first["verdict"]) == (
        "c" * 64,
        "malwarebazaar",
        "malicious",
    )
    assert validate_against_schema("server_incident_view", view(client)) == []


@requires_db
def test_replace_and_accumulate_retention(engine, tmp_path) -> None:
    f1 = write(tmp_path, "f1.csv", FEODO_CSV)
    ti.import_file(engine, ti.SOURCE_FEODO, f1, CFG, now=NOW)
    only_one = FEODO_CSV.replace(
        '"2026-11-03 08:00:00","198.51.100.9","8080","offline","2026-12-01","Pikabot"\n',
        "",
    )
    res = ti.import_file(
        engine,
        ti.SOURCE_FEODO,
        write(tmp_path, "f2.csv", only_one),
        CFG,
        now=NOW + timedelta(hours=6),
    )
    assert (res.rows, res.removed, res.total) == (1, 1, 1)  # replace feed: list = file

    mb = write(tmp_path, "mb.csv", MB_CSV)
    ti.import_file(engine, ti.SOURCE_MALWAREBAZAAR, mb, CFG, now=NOW)
    other = write(tmp_path, "mb2.csv", f"{EICAR[:-1]}0\n")
    res = ti.import_file(
        engine, ti.SOURCE_MALWAREBAZAAR, other, CFG, now=NOW + timedelta(days=29)
    )
    assert res.total == 3  # recent export accumulates
    res = ti.import_file(
        engine, ti.SOURCE_MALWAREBAZAAR, other, CFG, now=NOW + timedelta(days=31)
    )
    assert (res.removed, res.total) == (2, 1)  # 30-day retention


@requires_db
def test_failed_or_empty_load_keeps_old_rows(engine, tmp_path) -> None:
    ti.import_file(
        engine, ti.SOURCE_FEODO, write(tmp_path, "f.csv", FEODO_CSV), CFG, now=NOW
    )
    html = write(tmp_path, "err.html", "<html><body>401 Unauthorized</body></html>\n")
    with pytest.raises(ValueError, match="no valid rows"):
        ti.import_file(engine, ti.SOURCE_FEODO, html, CFG, now=NOW + timedelta(hours=6))
    with engine.connect() as conn:
        assert (
            conn.execute(
                select(func.count()).select_from(db.ti_indicators)
            ).scalar_one()
            == 2
        )
        state = ti.get_state(conn, "feed:feodotracker")
    assert state["ok"] is False and "no valid rows" in state["error"]
    assert state["loaded_utc"]  # the last good load is still recorded


def feed_transport(
    routes: dict[str, httpx.Response], seen: list[httpx.Request]
) -> httpx.Client:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        for key, resp in routes.items():
            if key in str(req.url):
                return resp
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


@requires_db
def test_refresh_feeds_download_auth_and_due(engine) -> None:
    seen: list[httpx.Request] = []
    client = feed_transport(
        {
            "mb-api": httpx.Response(200, text=MB_CSV),
            "feodotracker": httpx.Response(200, text=FEODO_CSV),
            "urlhaus": httpx.Response(503),
        },
        seen,
    )
    cfg = ti.TiConfig(lab_file=LAB_FILE, abusech_auth_key="SECRETKEY")
    out = ti.run_once(engine, cfg, None, now=NOW, client=client)
    assert out["malwarebazaar"] == 2 and out["feodotracker"] == 2
    assert out["urlhaus"] == "HTTP 503"
    mb_req = seen[0]
    assert mb_req.headers["Auth-Key"] == "SECRETKEY"
    assert "SECRETKEY" in mb_req.url.path  # the v2 export puts the key in the path
    with engine.connect() as conn:
        states = {r.key: r.value for r in conn.execute(select(db.ti_state))}
    assert "SECRETKEY" not in json.dumps(states)  # never stored or logged
    assert states["feed:urlhaus"]["ok"] is False

    seen.clear()
    ti.run_once(engine, cfg, None, now=NOW + timedelta(minutes=5), client=client)
    assert seen == []  # ok feeds wait refresh_hours, failed ones 15 min
    ti.run_once(engine, cfg, None, now=NOW + timedelta(minutes=16), client=client)
    assert [r.url.host for r in seen] == ["urlhaus-api.abuse.ch"]
    seen.clear()
    ti.run_once(
        engine, cfg, None, now=NOW + timedelta(hours=6, minutes=1), client=client
    )
    assert len(seen) == 3


@requires_db
def test_feed_needing_key_is_skipped_without_key(engine) -> None:
    seen: list[httpx.Request] = []
    client = feed_transport({"feodotracker": httpx.Response(200, text=FEODO_CSV)}, seen)
    cfg = ti.TiConfig(lab_file=LAB_FILE, urlhaus_url="off")
    out = ti.run_once(engine, cfg, None, now=NOW, client=client)
    assert out["malwarebazaar"] == "skipped" and out["feodotracker"] == 2
    assert [r.url.host for r in seen] == ["feodotracker.abuse.ch"]
    text = ti.format_status(ti.status(engine, cfg, NOW))
    assert "skipped: NEXUS_ABUSECH_AUTH_KEY unset" in text


@requires_db
def test_download_size_limit(engine) -> None:
    seen: list[httpx.Request] = []
    big = "1.2.3.4\n" * (1024 * 1024 // 8 + 10)
    client = feed_transport({"feodotracker": httpx.Response(200, text=big)}, seen)
    cfg = ti.TiConfig(lab_file=LAB_FILE, max_download_mb=1, urlhaus_url="off")
    out = ti.run_once(engine, cfg, None, now=NOW, client=client)
    assert "larger than" in out["feodotracker"]


@requires_db
def test_virustotal_end_to_end_queue_cap_and_restart(client, engine) -> None:
    load_lab(engine)
    post(client, l1())
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="k",
        vt_daily_cap=5,
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sha = req.url.path.rsplit("/", 1)[1]
        calls.append(sha)
        return (
            httpx.Response(200, json=vt_body(62))
            if sha == "a" * 64
            else httpx.Response(404)
        )

    vt, _ = vt_client(handler)
    out = ti.run_once(engine, cfg, vt, now=NOW)
    assert out["sweep"] == {"enriched": 1} and out["vt_calls"] == 4
    assert calls == [c * 64 for c in "abcd"]

    enr = view(client)["server"]["enrichment"]
    assert enr[0]["source"] == "virustotal" and enr[0]["verdict"] == "malicious"
    assert enr[0]["value"] == "a" * 64
    assert not [e for e in enr if e["source"] == "local-ti"]
    assert validate_against_schema("server_incident_view", view(client)) == []

    # a new incident with a cached hash: no call, VT row at once
    doc = l1()
    doc["incident_id"] = "linux-vm-01:INC-2"
    doc["process_nodes"][0]["sha256"] = "a" * 64
    post(client, doc)
    calls.clear()
    out = ti.run_once(engine, cfg, vt, now=NOW)
    assert calls == [] and out["vt_calls"] == 0

    # daily cap survives a restart: a fresh client, 4 calls used of 5
    doc = l1()
    doc["incident_id"] = "linux-vm-01:INC-3"
    doc["process_nodes"][0]["sha256"] = "e" * 64
    doc["process_nodes"][1]["sha256"] = "f" * 64
    post(client, doc)
    vt2, _ = vt_client(handler)
    out = ti.run_once(engine, cfg, vt2, now=NOW)
    assert out["vt_calls"] == 1
    with engine.connect() as conn:
        assert ti.vt_queue(conn, 10) == ["f" * 64]
    out = ti.run_once(engine, cfg, vt2, now=NOW + timedelta(days=1))
    assert out["vt_calls"] == 1  # next UTC day
    s = ti.status(engine, cfg, NOW + timedelta(days=1))
    assert s["virustotal"]["queue"] == 0


@requires_db
def test_enrichment_notifies_nexus_event(client, engine) -> None:
    load_lab(engine)
    post(client, l1())
    listener = psycopg.connect(ti._psycopg_dsn(TEST_DB_URL), autocommit=True)
    try:
        listener.execute(f"LISTEN {ti.NOTIFY_EVENT}")
        ti.sweep(engine, now=NOW, vt_state="disabled")
        notes = list(listener.notifies(timeout=2, stop_after=1))
    finally:
        listener.close()
    payload = json.loads(notes[0].payload)
    assert payload["type"] == "incident.updated"
    assert payload["id"] == l1()["incident_id"]
    assert payload["payload_summary"] == {
        "enrichment": 5,
        "verdicts": {"lab-test": 1, "unknown": 4},
    }


@requires_db
def test_ti_hashes_etag_and_heartbeat_version(client, engine, tmp_path) -> None:
    r = client.get("/api/v1/ti/hashes", headers=HL)
    assert r.status_code == 200 and r.text == "" and r.headers["etag"] == '"none"'
    load_lab(engine)
    ti.import_file(
        engine, ti.SOURCE_MALWAREBAZAAR, write(tmp_path, "mb.csv", MB_CSV), CFG, now=NOW
    )

    r = client.get("/api/v1/ti/hashes", headers=HL)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text.splitlines() == sorted([EICAR, B, "c" * 64])
    etag = r.headers["etag"]
    assert (
        client.get(
            "/api/v1/ti/hashes", headers={**HL, "If-None-Match": etag}
        ).status_code
        == 304
    )
    assert (
        client.get(
            "/api/v1/ti/hashes", headers={**HL, "If-None-Match": f'"x", W/{etag}'}
        ).status_code
        == 304
    )
    assert (
        client.get("/api/v1/ti/hashes", headers=H).status_code == 200
    )  # dashboard reader
    assert client.get("/api/v1/ti/hashes").status_code == 401

    hb = load_fixture("heartbeat_example.json")
    body = client.post(
        "/api/v1/endpoints/linux-vm-01/heartbeat", json=hb, headers=HL
    ).json()
    assert f'"{body["ti_hashes_version"]}"' == etag

    # same content loaded again: same version (agents do not refetch)
    ti.import_file(
        engine,
        ti.SOURCE_MALWAREBAZAAR,
        write(tmp_path, "mb.csv", MB_CSV),
        CFG,
        now=NOW + timedelta(hours=6),
    )
    assert client.get("/api/v1/ti/hashes", headers=HL).headers["etag"] == etag


@requires_db
def test_run_loop_once_and_status(client, engine) -> None:
    post(client, l1())
    cfg = ti.TiConfig(
        lab_file=LAB_FILE, malwarebazaar_url="off", feodo_url="off", urlhaus_url="off"
    )
    ti.run(engine, TEST_DB_URL, cfg, max_loops=1)
    s = ti.status(engine, cfg, NOW)
    assert s["feeds"][0]["source"] == "lab-indicators" and s["feeds"][0]["rows"] == 3
    assert s["feeds"][0]["health"] == "ok"
    assert s["incidents_enriched"] == 1 and s["hits"] == 1
    assert s["hashlist"]["count"] == 1
    assert s["virustotal"]["enabled"] is False
    text = ti.format_status(s)
    assert "lab-indicators" in text and "virustotal: off" in text


@requires_db
def test_manage_ti_commands(engine, monkeypatch, tmp_path, capsys) -> None:
    from server import manage

    monkeypatch.setenv("NEXUS_TI_LAB_FILE", str(LAB_FILE))
    res = manage.ti_import(
        "feodotracker", str(write(tmp_path, "f.csv", FEODO_CSV)), engine
    )
    assert res.total == 2
    out = manage.ti_status(engine)
    assert "feodotracker" in out and "2" in out


@requires_db
def test_virustotal_server_error_is_retried_not_cached(client, engine) -> None:
    post(client, l1())
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="k",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )

    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=req)

    vt, _ = vt_client(boom)
    out = ti.run_once(engine, cfg, vt, now=NOW)
    assert out["vt_calls"] == 0
    with engine.connect() as conn:
        assert len(ti.vt_queue(conn, 10)) == 4  # nothing cached, all still queued
        assert ti.vt_calls_today(conn, NOW) == 4  # every attempt costs quota
        assert ti.vt_recent_calls(conn, NOW) == 4
    # each failed hash waits 10 min instead of blocking the head of the queue
    assert all(vt.waiting(c * 64) for c in "abcd")


@requires_db
def test_run_survives_missing_lab_file(client, engine, tmp_path) -> None:
    cfg = ti.TiConfig(
        lab_file=tmp_path / "missing.csv",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    post(client, l1())
    ti.run(engine, TEST_DB_URL, cfg, max_loops=1)
    with engine.connect() as conn:
        assert ti.get_state(conn, "feed:lab-indicators")["ok"] is False
        assert (
            conn.execute(select(func.count()).select_from(db.ti_enriched)).scalar_one()
            == 1
        )


@requires_db
def test_reconcile_unknown_row_left_by_a_race(client, engine) -> None:
    post(client, l1())
    ti.sweep(engine, now=NOW, vt_state="queued")
    # the VT answer for "a"*64 was cached, but this incident kept its unknown row
    with engine.begin() as conn:
        conn.execute(
            db.ti_lookups.insert().values(
                indicator_type="sha256",
                value=A,
                provider="virustotal",
                result=ti.vt_summary(A, 200, vt_body(10)),
                fetched_utc=NOW,
            )
        )
    assert ti.reconcile_cached(engine) == 1
    enr = view(client)["server"]["enrichment"]
    assert (enr[0]["value"], enr[0]["source"], enr[0]["verdict"]) == (
        A,
        "virustotal",
        "malicious",
    )
    assert ti.reconcile_cached(engine) == 0


# ---------------------------------------------------------------- review fixes (Anas, #32)


def test_download_never_logs_the_key_and_keeps_it_on_one_host(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """B1: httpx logs request URLs at INFO and the export URL carries the key."""
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.host == "mb-api.abuse.ch":
            return httpx.Response(
                302, headers={"location": "https://cdn.example.net/recent.csv"}
            )
        return httpx.Response(200, text=MB_CSV)

    from server.config import setup_logging

    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    try:
        setup_logging("DEBUG")  # the production setup, at its most verbose
        root.addHandler(caplog.handler)
        caplog.handler.setLevel(logging.DEBUG)
        key = "FAKEKEY-a1b2c3d4e5"
        cfg = ti.TiConfig(lab_file=LAB_FILE, abusech_auth_key=key)
        client = httpx.Client(transport=httpx.MockTransport(handler))
        size = ti.download(cfg.malwarebazaar_url, tmp_path / "f", cfg, client)
    finally:
        root.handlers[:], _ = saved
        root.setLevel(saved[1])
    assert size == len(MB_CSV.encode())
    assert key not in caplog.text
    assert [r.url.host for r in seen] == ["mb-api.abuse.ch", "cdn.example.net"]
    assert seen[0].headers["Auth-Key"] == key
    assert "auth-key" not in seen[1].headers  # never sent to another host
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING


def test_download_redirect_loop_and_same_host_keeps_header(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def loop(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(302, headers={"location": "/again"})

    cfg = ti.TiConfig(lab_file=LAB_FILE, abusech_auth_key="k")
    client = httpx.Client(transport=httpx.MockTransport(loop))
    with pytest.raises(RuntimeError, match="redirects"):
        ti.download("https://feodotracker.abuse.ch/x", tmp_path / "f", cfg, client)
    assert all(r.headers["Auth-Key"] == "k" for r in seen)  # same host: kept


def test_virustotal_bad_json_is_a_retryable_error() -> None:
    vt, _ = vt_client(lambda req: httpx.Response(200, text="<html>oops</html>"))
    with pytest.raises(ti.VtError):
        vt.lookup(EICAR)
    assert vt.waiting(EICAR)
    vt, _ = vt_client(lambda req: httpx.Response(200, json={"data": []}))
    with pytest.raises(ti.VtError):
        vt.lookup(A)
    vt, _ = vt_client(lambda req: httpx.Response(500))
    with pytest.raises(ti.VtError):
        vt.lookup(A)


def test_token_bucket_spend_after_restart() -> None:
    b = ti.TokenBucket(4, Clock())
    b.spend(3)
    assert b.take() and not b.take()


@requires_db
def test_eicar_lab_hash_gets_virustotal_row_beside_lab_test(client, engine) -> None:
    """P1: a hash only the lab file knows is still looked up once."""
    load_lab(engine)
    doc = l1()
    doc["process_nodes"][0]["sha256"] = EICAR
    post(client, doc)
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="k",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sha = req.url.path.rsplit("/", 1)[1]
        calls.append(sha)
        return (
            httpx.Response(200, json=vt_body(62))
            if sha == EICAR
            else httpx.Response(404)
        )

    vt, _ = vt_client(handler)
    ti.run_once(engine, cfg, vt, now=NOW)
    assert calls[0] == EICAR
    enr = view(client)["server"]["enrichment"]
    eicar = [(e["source"], e["verdict"]) for e in enr if e["value"] == EICAR]
    assert eicar == [("virustotal", "malicious"), ("lab-indicators", "lab-test")]
    assert validate_against_schema("server_incident_view", view(client)) == []
    # nothing left to do: the lab row is not queued again, reconcile is quiet
    with engine.connect() as conn:
        assert EICAR not in ti.vt_queue(conn, 10)
    assert ti.reconcile_cached(engine) == 0


@requires_db
def test_malwarebazaar_hit_does_not_spend_virustotal(client, engine, tmp_path) -> None:
    ti.import_file(
        engine, ti.SOURCE_MALWAREBAZAAR, write(tmp_path, "mb.csv", MB_CSV), CFG, now=NOW
    )
    doc = l1()
    for p in doc["process_nodes"]:
        p["sha256"] = B
    for e in doc["evidence"]:
        if e["event"].get("sha256"):
            e["event"]["sha256"] = B
    post(client, doc)
    ti.sweep(engine, now=NOW, vt_state="queued")
    with engine.connect() as conn:
        assert ti.vt_queue(conn, 10) == []


@requires_db
def test_cap_reached_loop_sleeps_normally(client, engine) -> None:
    post(client, l1())
    cfg = ti.TiConfig(lab_file=LAB_FILE, vt_api_key="k", vt_daily_cap=1)
    ti.sweep(engine, now=NOW, vt_state="queued")
    vt, clock = vt_client(lambda req: httpx.Response(404))
    vt.bucket.spend(4)
    assert ti.vt_wait_s(engine, vt, cfg, NOW) == pytest.approx(15.0)  # next token
    ti.record_vt_attempt(engine, NOW, 4)
    assert ti.vt_wait_s(engine, vt, cfg, NOW) == ti.SWEEP_INTERVAL_S  # cap used up
    with engine.connect() as conn:
        assert ti.vt_calls_today(conn, NOW + timedelta(days=1)) == 0


@requires_db
def test_run_restores_recent_vt_calls_into_the_bucket(
    client, engine, monkeypatch
) -> None:
    now = datetime.now(UTC)
    for _ in range(4):
        ti.record_vt_attempt(engine, now, 4)
    made: list[ti.VirusTotal] = []
    real = ti.VirusTotal

    def spy(*a: Any, **k: Any) -> ti.VirusTotal:
        made.append(real(*a, **k))
        return made[-1]

    monkeypatch.setattr(ti, "VirusTotal", spy)
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="k",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    monkeypatch.setattr(ti, "vt_step", lambda *a, **k: 0)
    ti.run(engine, TEST_DB_URL, cfg, max_loops=1)
    assert made[0].bucket.tokens < 1  # 4 calls in the last minute: bucket empty


@requires_db
def test_empty_real_feed_is_accepted(engine, tmp_path) -> None:
    ti.import_file(
        engine, ti.SOURCE_FEODO, write(tmp_path, "f.csv", FEODO_CSV), CFG, now=NOW
    )
    empty = "# abuse.ch Feodo Tracker\n# no entries right now\n"
    res = ti.import_file(
        engine,
        ti.SOURCE_FEODO,
        write(tmp_path, "e.csv", empty),
        CFG,
        now=NOW + timedelta(hours=6),
    )
    assert (res.rows, res.total) == (0, 0)


# ---------------------------------------------------------------- preflight (ti-check)


@requires_db
def test_preflight_offline_keys_last(engine) -> None:
    load_lab(engine)
    checks = {c.name: c for c in ti.preflight(engine, CFG, now=NOW)}
    assert checks["database"].ok is True
    assert (
        checks["lab file"].ok is True and "EICAR included" in checks["lab file"].detail
    )
    assert checks["abuse.ch key"].ok is None  # a warning, not a failure: keys go last
    assert checks["virustotal key"].ok is None
    assert checks["feed lab-indicators"].ok is True
    report = ti.format_checks(list(checks.values()))
    assert report.endswith("(usually the keys, which go in last)")


@requires_db
def test_preflight_missing_schema_stops_early(engine) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE ti_state")
    checks = ti.preflight(engine, CFG, now=NOW)
    assert [(c.name, c.ok) for c in checks] == [("database", False)]
    assert "init-db" in checks[0].detail
    db.create_all(engine)


@requires_db
def test_preflight_online_with_keys(engine) -> None:
    load_lab(engine)
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        host = req.url.host
        if host == "mb-api.abuse.ch":
            return httpx.Response(200, text=MB_CSV)
        if host == "feodotracker.abuse.ch":
            return httpx.Response(200, text="<html>login required</html>")
        if host == "urlhaus-api.abuse.ch":
            return httpx.Response(401)
        return httpx.Response(200, json=vt_body(66))

    cfg = ti.TiConfig(lab_file=LAB_FILE, abusech_auth_key="SECRET", vt_api_key="k")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    checks = {
        c.name: c
        for c in ti.preflight(engine, cfg, online=True, client=client, now=NOW)
    }
    assert checks["online malwarebazaar"].ok is True
    assert "2 valid indicators" in checks["online malwarebazaar"].detail
    assert checks["online feodotracker"].ok is False
    assert "no valid rows" in checks["online feodotracker"].detail
    assert checks["online urlhaus"].ok is False
    assert checks["online urlhaus"].detail == "HTTP 401"
    vt = checks["online virustotal"]
    assert vt.ok is True and "EICAR = malicious (66/126 engines)" in vt.detail
    report = ti.format_checks(list(checks.values()))
    assert "SECRET" not in report and report.endswith("2 failed, 3 warnings")
    with engine.connect() as conn:
        assert ti.vt_calls_today(conn, NOW) == 1  # the probe counts against the cap
        assert (
            conn.execute(
                select(func.count()).select_from(db.ti_indicators)
            ).scalar_one()
            == 3
        )  # probes never write feeds


@requires_db
def test_preflight_online_bad_vt_key(engine) -> None:
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="wrong",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(401)))
    checks = ti.preflight(engine, cfg, online=True, client=client, now=NOW)
    assert checks[-1].name == "online virustotal" and checks[-1].ok is False
    assert "wrong NEXUS_VT_API_KEY" in checks[-1].detail


@requires_db
def test_preflight_online_error_never_shows_key(engine) -> None:
    """The MalwareBazaar URL carries the key in its path; a transport error quotes the
    URL. Without redact() this test fails (proven by removing it)."""

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "mb-api.abuse.ch":
            raise httpx.ConnectError(f"connection refused: {req.url}", request=req)
        if req.url.host == "www.virustotal.com":
            raise httpx.ReadTimeout(f"timeout VTKEY-123 {req.url}", request=req)
        return httpx.Response(200, text=FEODO_CSV)

    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        abusech_auth_key="SECRET-abc",
        vt_api_key="VTKEY-123",
        urlhaus_url="off",
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    checks = {
        c.name: c
        for c in ti.preflight(engine, cfg, online=True, client=client, now=NOW)
    }
    mb = checks["online malwarebazaar"]
    assert mb.ok is False and "connection refused" in mb.detail and "***" in mb.detail
    report = ti.format_checks(list(checks.values()))
    assert "SECRET-abc" not in report and "VTKEY-123" not in report


@requires_db
def test_preflight_online_vt_429_is_a_warning(engine) -> None:
    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        vt_api_key="k",
        malwarebazaar_url="off",
        feodo_url="off",
        urlhaus_url="off",
    )
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429)))
    checks = ti.preflight(engine, cfg, online=True, client=client, now=NOW)
    assert checks[-1].name == "online virustotal" and checks[-1].ok is None
    assert "rate limited" in checks[-1].detail


SETUP_SCRIPT = ROOT / "server" / "deploy" / "setup-ti.sh"


def _load_env_with_bash(path: Path, *names: str) -> dict[str, str]:
    """Source the script in library mode (no root, no install) and run load_env."""
    import subprocess

    prog = (
        'SETUP_TI_LIB_ONLY=1; . "$1"; shift; f="$1"; shift; load_env "$f"; '
        'for n in "$@"; do printf "%s=%s\\0" "$n" "${!n-<unset>}"; done'
    )
    out = subprocess.run(
        ["bash", "-c", prog, "bash", str(SETUP_SCRIPT), str(path), *names],
        check=True,
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    ).stdout
    return dict(item.split("=", 1) for item in out.split("\0") if item)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_setup_load_env_is_literal(tmp_path) -> None:
    marker = tmp_path / "pwned"
    env = tmp_path / "nexus.env"
    env.write_text(
        "# comment\n"
        "\n"
        "NEXUS_DB_URL=postgresql+psycopg://nexus:p&ss;w$rd@db:5432/nexus?a=1&b=2\n"
        f"A_SUBST=$(touch {marker})\n"
        f"B_TICK=`touch {marker}`\n"
        "  export C_EXPORTED = value with spaces\n"
        'D_DQ="quoted $HOME"\n'
        "E_SQ='single'\n"
        "F_EMPTY=\n"
        "not a variable line\n"
        "G_LAST=no-newline"
    )
    got = _load_env_with_bash(
        env,
        "NEXUS_DB_URL",
        "A_SUBST",
        "B_TICK",
        "C_EXPORTED",
        "D_DQ",
        "E_SQ",
        "F_EMPTY",
        "G_LAST",
    )
    assert got["NEXUS_DB_URL"] == (
        "postgresql+psycopg://nexus:p&ss;w$rd@db:5432/nexus?a=1&b=2"
    )
    assert got["A_SUBST"] == f"$(touch {marker})"
    assert got["B_TICK"] == f"`touch {marker}`"
    assert got["C_EXPORTED"] == " value with spaces"
    assert got["D_DQ"] == "quoted $HOME"
    assert got["E_SQ"] == "single"
    assert got["F_EMPTY"] == ""
    assert got["G_LAST"] == "no-newline"
    assert not marker.exists()  # nothing was executed


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_setup_key_pattern_catches_indented_and_export(tmp_path) -> None:
    import subprocess

    prog = 'SETUP_TI_LIB_ONLY=1; . "$1"; grep -Eq "$KEY_RE" "$2"'
    cases = {
        "NEXUS_VT_API_KEY=abc\n": 0,
        "  NEXUS_VT_API_KEY=abc\n": 0,
        "export NEXUS_ABUSECH_AUTH_KEY = abc\n": 0,
        "NEXUS_VT_API_KEY=\n": 1,  # empty placeholder is fine
        "# NEXUS_VT_API_KEY=abc\n": 1,
        "NEXUS_DB_URL=x\n": 1,
    }
    for text, code in cases.items():
        f = tmp_path / "shared.env"
        f.write_text(text)
        res = subprocess.run(
            ["bash", "-c", prog, "bash", str(SETUP_SCRIPT), str(f)], check=False
        )
        assert res.returncode == code, text


def test_setup_script_is_valid_bash() -> None:
    import subprocess

    script = SETUP_SCRIPT
    if os.name != "nt":  # Windows checkouts have no executable bit
        assert script.stat().st_mode & 0o111
    subprocess.run(["bash", "-n", str(script)], check=True)
    text = script.read_text()
    # keys are only ever loaded from the TI env file, never written by the script
    assert "NEXUS_ABUSECH_AUTH_KEY=\n" in text and "NEXUS_VT_API_KEY=\n" in text


def test_urlhaus_default_is_keyed_v2_export() -> None:
    """abuse.ch answers 410 Gone to the old keyless csv_recent URL (2026-10-21)."""
    url = ti.TiConfig().urlhaus_url
    assert url.startswith("https://urlhaus-api.abuse.ch/v2/files/exports/")
    assert "{auth_key}" in url  # skipped (WARN) until NEXUS_ABUSECH_AUTH_KEY is set


def test_download_410_explains_retired_url(tmp_path) -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(410)))
    with pytest.raises(RuntimeError, match="HTTP 410: abuse.ch retired this URL"):
        ti.download("https://example.org/old.csv", tmp_path / "f", CFG, client)


@requires_db
def test_failing_urlhaus_download_never_stores_or_logs_key(engine, caplog) -> None:
    """URLhaus v2 puts the key in the path too; a transport error that quotes the URL
    must reach ti_state and the log redacted."""

    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"connection reset: {req.url}", request=req)

    cfg = ti.TiConfig(
        lab_file=LAB_FILE,
        abusech_auth_key="URLHAUSKEY",
        malwarebazaar_url="off",
        feodo_url="off",
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    with caplog.at_level(logging.DEBUG):
        out = ti.run_once(engine, cfg, None, now=NOW, client=client)
    assert "connection reset" in out["urlhaus"] and "URLHAUSKEY" not in out["urlhaus"]
    with engine.connect() as conn:
        state = conn.execute(
            select(db.ti_state.c.value).where(db.ti_state.c.key == "feed:urlhaus")
        ).scalar_one()
    assert state["ok"] is False and "{auth_key}" in state["from"]
    assert "URLHAUSKEY" not in json.dumps(state)
    logged = [r for r in caplog.records if r.getMessage() == "feed download failed"]
    assert logged  # the warning was captured, with its structured fields...
    assert "URLHAUSKEY" not in json.dumps([vars(r).get("fields") for r in logged])
    assert "URLHAUSKEY" not in caplog.text  # ...and nothing shows the key
    assert "MalwareBazaar and URLhaus are skipped" in ti.format_checks(
        ti.preflight(engine, ti.TiConfig(lab_file=LAB_FILE), now=NOW)
    )
