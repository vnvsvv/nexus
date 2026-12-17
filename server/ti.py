"""Threat intelligence feeds and incident enrichment (process: nexus-ti). Roadmap: R7.

Spec: prompts/RAKAN-gateway-server.md section 6, docs/04-DETECTION-TI-RESPONSE.md section 2.

What it does:
- Feeds -> ti_indicators: abuse.ch MalwareBazaar (sha256), Feodo Tracker (C2 IPs),
  URLhaus (malware hosts: domain or IP) and lab/ti/lab-indicators.csv (tagged lab-test).
  Each download is written to a temp file first and loaded in one transaction, so a
  failed or empty download never removes what is already in the table.
- enrich(incident version): extract indicators (process sha256, remote IP and IP:port of
  connections, DNS query names), one local lookup, VirusTotal cache, then write the
  contract `Enrichment` rows into incident_enrichment and NOTIFY nexus_event.
- VirusTotal v3 file lookups for hashes that no local source knows and that are not in
  ti_lookups yet: token bucket 4/min, daily cap 500 counted from ti_lookups (survives a
  restart), optional (NEXUS_VT_API_KEY unset = skipped). A hash is looked up once ever.
- The hash list for GET /api/v1/ti/hashes (rule NX-ANY-001) is every sha256 in
  ti_indicators; its version lives in ti_state["hashlist"].

Worker loop (same shape as the correlator): check the schema, load the lab file, then
repeat: refresh due feeds, sweep un-enriched incident versions, run due VirusTotal
lookups, wait for NOTIFY nexus_incident or a timer. PostgreSQL is the queue; a lost
NOTIFY is caught by the next sweep. No Linux capabilities; outbound HTTPS only.
TI never blocks anything (docs/04 section 3.4): it only adds context.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, NamedTuple
from urllib.parse import urlsplit

import httpx
import psycopg
from sqlalchemy import Connection, Engine, and_, delete, func, inspect, or_, select
from sqlalchemy import tuple_ as sa_tuple
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError

from nexus_contracts import Enrichment, Incident
from server import db
from server.correlator import _psycopg_dsn, wait_for_notify

log = logging.getLogger("nexus.ti")
# httpx logs every request URL at INFO, and the MalwareBazaar and URLhaus export URLs
# carry the abuse.ch key in their path. Keep both client loggers quiet for every entry point that
# imports this module (nexus-ti, manage ti-refresh).
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

ROOT = Path(__file__).resolve().parents[1]

NOTIFY_INCIDENT = "nexus_incident"  # sent by nexus-api when an incident is stored
NOTIFY_EVENT = (
    "nexus_event"  # read by the SSE stream (R3b): {type, id, payload_summary}
)

SOURCE_LAB = "lab-indicators"
SOURCE_MALWAREBAZAAR = "malwarebazaar"
SOURCE_FEODO = "feodotracker"
SOURCE_URLHAUS = "urlhaus"
SOURCE_VT = "virustotal"
SOURCE_LOCAL = "local-ti"  # "we checked every local source and nothing knows this hash"

# Verdict shown for a hit in each local source. Everything in an abuse.ch feed was
# reported as malware; the lab file is a deliberate test marker, never "malicious".
SOURCE_VERDICT = {
    SOURCE_LAB: "lab-test",
    SOURCE_MALWAREBAZAAR: "malicious",
    SOURCE_FEODO: "malicious",
    SOURCE_URLHAUS: "malicious",
}

# Dashboard order: the most important verdict first.
VERDICT_ORDER = {
    "malicious": 0,
    "suspicious": 1,
    "lab-test": 2,
    "unknown": 3,
    "clean": 4,
}
TYPE_ORDER = {"sha256": 0, "ip_port": 1, "ip": 2, "domain": 3, "url": 4}

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)

VT_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
VT_GUI = "https://www.virustotal.com/gui/file/{sha256}"
VT_MALICIOUS_MIN = 3  # engines saying malicious before the verdict is "malicious"
VT_LOCK = 0x4E585449  # advisory lock id ("NXTI") for the VirusTotal counters
FEED_LOCK = 0x4E584644  # advisory lock id ("NXFD"): one feed load at a time
USER_AGENT = "nexus-ti/1.0"
BATCH = 5000
FEED_RETRY_S = 900  # a failed feed is retried after 15 min, not at the next 60 s tick
SWEEP_INTERVAL_S = 60.0


# ---------------------------------------------------------------- configuration


@dataclass(frozen=True)
class Feed:
    source: str
    url: str  # may contain {auth_key}
    parse: Callable[[Iterable[str]], Iterator[Indicator]]
    accumulate: bool  # True: rows stay for retention_days; False: the file is the list


@dataclass(frozen=True)
class TiConfig:
    """nexus-ti settings from the environment. Kept out of server.config.Settings so the
    API process never holds the abuse.ch or VirusTotal keys."""

    abusech_auth_key: str | None = None
    vt_api_key: str | None = None
    refresh_hours: float = 6.0
    retention_days: int = 30
    lab_file: Path = ROOT / "lab" / "ti" / "lab-indicators.csv"
    malwarebazaar_url: str = (
        "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
    )
    feodo_url: str = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
    # abuse.ch retired the keyless downloads (410 Gone since 2026-10-21); the v2 export
    # needs the same Auth-Key as MalwareBazaar, in the path. Same CSV columns.
    urlhaus_url: str = (
        "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
    )
    max_download_mb: int = 256
    vt_per_minute: int = 4
    vt_daily_cap: int = 500

    @classmethod
    def from_env(cls) -> TiConfig:
        e = os.environ.get
        d = cls()
        return cls(
            abusech_auth_key=e("NEXUS_ABUSECH_AUTH_KEY", "").strip() or None,
            vt_api_key=e("NEXUS_VT_API_KEY", "").strip() or None,
            refresh_hours=_positive(float, "NEXUS_TI_REFRESH_HOURS", d.refresh_hours),
            retention_days=_positive(int, "NEXUS_TI_RETENTION_DAYS", d.retention_days),
            lab_file=Path(e("NEXUS_TI_LAB_FILE", "").strip() or d.lab_file),
            malwarebazaar_url=e("NEXUS_TI_MALWAREBAZAAR_URL", "").strip()
            or d.malwarebazaar_url,
            feodo_url=e("NEXUS_TI_FEODO_URL", "").strip() or d.feodo_url,
            urlhaus_url=e("NEXUS_TI_URLHAUS_URL", "").strip() or d.urlhaus_url,
            max_download_mb=_positive(
                int, "NEXUS_TI_MAX_DOWNLOAD_MB", d.max_download_mb
            ),
            vt_per_minute=_positive(int, "NEXUS_VT_PER_MINUTE", d.vt_per_minute),
            vt_daily_cap=_positive(int, "NEXUS_VT_DAILY_CAP", d.vt_daily_cap),
        )

    def feeds(self) -> list[Feed]:
        """Downloaded feeds. A URL set to 'off' disables that feed."""
        all_feeds = [
            Feed(
                SOURCE_MALWAREBAZAAR,
                self.malwarebazaar_url,
                parse_malwarebazaar,
                True,
            ),
            Feed(SOURCE_FEODO, self.feodo_url, parse_feodo, False),
            Feed(SOURCE_URLHAUS, self.urlhaus_url, parse_urlhaus, True),
        ]
        return [f for f in all_feeds if f.url.lower() != "off"]


def _positive(kind: type, name: str, default: Any) -> Any:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    value = kind(raw)
    if value <= 0:
        raise RuntimeError(f"{name} must be positive, got {raw!r}")
    return value


# ---------------------------------------------------------------- normalization


class Indicator(NamedTuple):
    """One feed row for ti_indicators (a table row, not a contract object)."""

    type: str
    value: str
    tags: tuple[str, ...] = ()
    raw: dict[str, Any] | None = None


def norm_sha256(value: str | None) -> str | None:
    v = (value or "").strip().lower()
    return v if SHA256_RE.match(v) else None


def norm_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip().strip("[]")))
    except ValueError:
        return None


def norm_port(value: Any) -> int | None:
    try:
        port = int(str(value).strip())
    except ValueError:
        return None
    return port if 0 < port <= 65535 else None


def fmt_ip_port(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def norm_ip_port(value: str | None) -> str | None:
    v = (value or "").strip()
    host, sep, port = v.rpartition(":")
    ip, p = norm_ip(host), norm_port(port)
    if not sep or ip is None or p is None:
        return None
    if ":" in ip and not host.startswith("["):
        return None  # IPv6 needs brackets: [::1]:443
    return fmt_ip_port(ip, p)


def norm_domain(value: str | None) -> str | None:
    v = (value or "").strip().lower().rstrip(".")
    if norm_ip(v) is not None:
        return None
    return v if DOMAIN_RE.match(v) else None


NORMALIZERS: dict[str, Callable[[str], str | None]] = {
    "sha256": norm_sha256,
    "ip": norm_ip,
    "ip_port": norm_ip_port,
    "domain": norm_domain,
}


def _tags(*values: str | None) -> tuple[str, ...]:
    out: list[str] = []
    for v in values:
        for t in re.split(r"[;,]", v or ""):
            t = t.strip()
            if t and t.lower() not in ("n/a", "none", "null") and t not in out:
                out.append(t)
    return tuple(out)


# ---------------------------------------------------------------- feed parsers
# Every parser takes text lines and yields valid Indicators; bad lines are skipped and
# counted by the caller (input count minus output count is logged per load).


def _csv_rows(lines: Iterable[str], header: str | None = None) -> Iterator[list[str]]:
    """CSV rows without '#' comment lines, except a commented header line that names
    `header` (abuse.ch writes '# "first_seen_utc","sha256_hash",...'). abuse.ch quotes
    fields and puts a space after the comma, hence skipinitialspace."""

    def data() -> Iterator[str]:
        for ln in lines:
            s = ln.strip()
            if not s:
                continue
            if s.startswith("#"):
                body = s.lstrip("#").strip()
                if header and header in body and "," in body:
                    yield body
                continue
            yield ln

    for row in csv.reader(data(), skipinitialspace=True):
        yield [c.strip() for c in row]


def _header_index(row: list[str], *names: str) -> dict[str, int] | None:
    low = [c.lower().lstrip("# ").strip() for c in row]
    if not any(n in low for n in names):
        return None
    return {name: i for i, name in enumerate(low)}


def parse_lab(lines: Iterable[str]) -> Iterator[Indicator]:
    """lab/ti/lab-indicators.csv: type,value,tags (tags separated by ';')."""
    for row in _csv_rows(lines):
        if len(row) < 2 or row[0].lower() == "type":
            continue
        kind = row[0].lower()
        norm = NORMALIZERS.get(kind)
        value = norm(row[1]) if norm else None
        if value is None:
            continue
        tags = _tags(row[2] if len(row) > 2 else "")
        if "lab-test" not in tags:
            tags = ("lab-test", *tags)
        yield Indicator(kind, value, tags, {})


MB_COLUMNS = {
    name: i
    for i, name in enumerate(
        (
            "first_seen_utc",
            "sha256_hash",
            "md5_hash",
            "sha1_hash",
            "reporter",
            "file_name",
            "file_type_guess",
            "mime_type",
            "signature",
            "clamav",
            "vtpercent",
            "imphash",
            "ssdeep",
            "tlsh",
        )
    )
}


def parse_malwarebazaar(lines: Iterable[str]) -> Iterator[Indicator]:
    """MalwareBazaar CSV export (first_seen_utc, sha256_hash, ..., signature, ...) or the
    plain-text sha256 list. Without a header the first 64-hex field is the hash."""
    cols: dict[str, int] | None = None
    for row in _csv_rows(lines, "sha256_hash"):
        head = _header_index(row, "sha256_hash")
        if head is not None:
            cols = head
            continue
        if cols is None and len(row) >= 9 and norm_sha256(row[1]):
            cols = MB_COLUMNS  # headerless CSV export in the documented column order
        if cols is not None and "sha256_hash" in cols:
            sha = norm_sha256(_get(row, cols, "sha256_hash"))
        else:
            sha = next((s for s in map(norm_sha256, row) if s), None)
        if sha is None:
            continue
        raw: dict[str, Any] = {}
        tags: tuple[str, ...] = ()
        if cols is not None:
            raw = {
                k: v
                for k in ("first_seen_utc", "file_type_guess", "signature", "file_name")
                if (v := _get(row, cols, k)) and v.lower() != "n/a"
            }
            tags = _tags(
                _get(row, cols, "signature"), _get(row, cols, "file_type_guess")
            )
        yield Indicator("sha256", sha, tags, raw)


def parse_feodo(lines: Iterable[str]) -> Iterator[Indicator]:
    """Feodo Tracker ipblocklist.csv: first_seen_utc, dst_ip, dst_port, c2_status,
    last_online, malware. One `ip` indicator per C2 server (port kept in raw)."""
    cols = {
        "first_seen_utc": 0,
        "dst_ip": 1,
        "dst_port": 2,
        "c2_status": 3,
        "last_online": 4,
        "malware": 5,
    }
    for row in _csv_rows(lines, "dst_ip"):
        head = _header_index(row, "dst_ip")
        if head is not None:
            cols = head
            continue
        ip = norm_ip(_get(row, cols, "dst_ip"))
        if ip is None:
            continue
        raw = {
            k: v
            for k in ("dst_port", "c2_status", "last_online", "malware")
            if (v := _get(row, cols, k))
        }
        yield Indicator("ip", ip, _tags(_get(row, cols, "malware"), "botnet-c2"), raw)


def parse_urlhaus(lines: Iterable[str]) -> Iterator[Indicator]:
    """URLhaus CSV: id, dateadded, url, url_status, last_online, threat, tags,
    urlhaus_link, reporter. One indicator per host (domain or IP), URLs folded in."""
    cols = {
        "id": 0,
        "dateadded": 1,
        "url": 2,
        "url_status": 3,
        "last_online": 4,
        "threat": 5,
        "tags": 6,
        "urlhaus_link": 7,
    }
    hosts: dict[tuple[str, str], dict[str, Any]] = {}
    for row in _csv_rows(lines, "url_status"):
        head = _header_index(row, "url_status")
        if head is not None:
            cols = head
            continue
        url = _get(row, cols, "url")
        try:
            host = urlsplit(url).hostname if url else None
        except ValueError:
            host = None
        if not host:
            continue
        ip = norm_ip(host)
        key = ("ip", ip) if ip else ("domain", norm_domain(host) or "")
        if not key[1]:
            continue
        h = hosts.setdefault(key, {"tags": [], "urls": 0, "online": 0, "example": url})
        h["urls"] += 1
        if _get(row, cols, "url_status") == "online":
            h["online"] += 1
        for t in _tags(_get(row, cols, "threat"), _get(row, cols, "tags")):
            if t not in h["tags"]:
                h["tags"].append(t)
    for (kind, value), h in hosts.items():
        raw = {
            "urls": h["urls"],
            "online_urls": h["online"],
            "example_url": h["example"],
        }
        yield Indicator(kind, value, tuple(h["tags"][:10]), raw)


def _get(row: list[str], cols: dict[str, int], name: str) -> str:
    i = cols.get(name)
    return row[i] if i is not None and i < len(row) else ""


# ---------------------------------------------------------------- incident indicators


def extract_indicators(inc: Incident) -> list[tuple[str, str]]:
    """(indicator_type, value) pairs of one incident, de-duplicated, stable order:
    process and event sha256, then each connection's remote IP:port and IP, then DNS
    query names. Only what the endpoint observed; nothing is guessed."""
    out: list[tuple[str, str]] = []

    def add(kind: str, value: str | None) -> None:
        if value and (kind, value) not in out:
            out.append((kind, value))

    for p in inc.process_nodes:
        add("sha256", norm_sha256(p.sha256))
    for item in inc.evidence:
        add("sha256", norm_sha256(item.event.sha256))
    for c in inc.connections:
        if c.direction == "outbound":
            ip, port = norm_ip(c.dst_ip), norm_port(c.dst_port)
            if ip and _interesting_ip(ip):
                if port:
                    add("ip_port", fmt_ip_port(ip, port))
                add("ip", ip)
        else:  # inbound: the remote side is the source; its port is ephemeral
            ip = norm_ip(c.src_ip)
            if ip and _interesting_ip(ip):
                add("ip", ip)
    for item in inc.evidence:
        if item.event.dns is not None:
            add("domain", norm_domain(item.event.dns.query))
    return out


def _interesting_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not (a.is_loopback or a.is_unspecified or a.is_multicast)


# ---------------------------------------------------------------- VirusTotal


class TokenBucket:
    """`rate` tokens per minute, burst `rate`. clock is injectable for tests."""

    def __init__(self, rate: int, clock: Callable[[], float] = time.monotonic):
        self.rate = rate
        self.tokens = float(rate)
        self.clock = clock
        self.last = clock()

    def _refill(self) -> None:
        now = self.clock()
        self.tokens = min(self.rate, self.tokens + (now - self.last) * self.rate / 60)
        self.last = now

    def take(self) -> bool:
        self._refill()
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False

    def wait_s(self) -> float:
        self._refill()
        return 0.0 if self.tokens >= 1 else (1 - self.tokens) * 60 / self.rate

    def spend(self, n: int) -> None:
        """Start below full, e.g. after a restart that followed recent requests."""
        self._refill()
        self.tokens = max(0.0, self.tokens - n)


class VtRateLimited(Exception):
    """HTTP 429 from VirusTotal: back off for a minute."""


class VtAuthError(Exception):
    """HTTP 401/403: the key is wrong; VirusTotal is switched off for this run."""


def vt_summary(sha256: str, status: int, body: dict[str, Any] | None) -> dict[str, Any]:
    """The compact VT result we cache in ti_lookups.result (never the full JSON)."""
    if status == 404 or not body:
        return {"found": False}
    attrs = body.get("data", {}).get("attributes", {})
    if not isinstance(attrs, dict):
        raise ValueError("data.attributes missing")
    stats = attrs.get("last_analysis_stats", {}) or {}
    out: dict[str, Any] = {
        "found": True,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "engines": sum(
            int(stats.get(k, 0))
            for k in ("malicious", "suspicious", "undetected", "harmless")
        ),
    }
    label = (attrs.get("popular_threat_classification") or {}).get(
        "suggested_threat_label"
    )
    if label:
        out["label"] = str(label)
    if attrs.get("meaningful_name"):
        out["name"] = str(attrs["meaningful_name"])
    if attrs.get("type_description"):
        out["file_type"] = str(attrs["type_description"])
    if isinstance(attrs.get("last_analysis_date"), int):
        out["last_analysis_utc"] = db.iso_utc(
            datetime.fromtimestamp(attrs["last_analysis_date"], UTC)
        )
    return out


def vt_verdict(summary: dict[str, Any]) -> str:
    if not summary.get("found"):
        return "unknown"
    if summary.get("malicious", 0) >= VT_MALICIOUS_MIN:
        return "malicious"
    if summary.get("malicious", 0) > 0 or summary.get("suspicious", 0) > 0:
        return "suspicious"
    return "clean" if summary.get("engines", 0) > 0 else "unknown"


def vt_enrichment(
    sha256: str, summary: dict[str, Any], fetched: datetime
) -> Enrichment:
    detail = {k: v for k, v in summary.items() if k != "label"}
    detail["link"] = VT_GUI.format(sha256=sha256)
    return Enrichment(
        indicator_type="sha256",
        value=sha256,
        source=SOURCE_VT,
        verdict=vt_verdict(summary),
        tags=[summary["label"]] if summary.get("label") else [],
        detail=detail,
        fetched_utc=db.iso_utc(fetched),
    )


class VtError(Exception):
    """Timeout, 5xx or an answer that is not the expected JSON: not cached, retried."""


VT_RETRY_S = (
    600  # a hash whose lookup failed waits 10 min, the rest of the queue goes on
)


class VirusTotal:
    """GET /api/v3/files/{sha256} with a token bucket. The caller counts every attempt
    (on_attempt) in ti_state, which enforces the daily cap across restarts."""

    def __init__(
        self,
        api_key: str,
        client: httpx.Client | None = None,
        per_minute: int = 4,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client = client or httpx.Client(timeout=30.0)
        self.headers = {"x-apikey": api_key, "User-Agent": USER_AGENT}
        self.bucket = TokenBucket(per_minute, clock)
        self.blocked_until = 0.0
        self.retry_after: dict[str, float] = {}
        self.clock = clock

    def ready_in(self) -> float:
        return max(self.blocked_until - self.clock(), self.bucket.wait_s())

    def waiting(self, sha256: str) -> bool:
        return self.retry_after.get(sha256, 0.0) > self.clock()

    def lookup(
        self, sha256: str, on_attempt: Callable[[], None] | None = None
    ) -> dict[str, Any] | None:
        """Summary dict, or None when no token is free right now."""
        if self.clock() < self.blocked_until or not self.bucket.take():
            return None
        if on_attempt is not None:
            on_attempt()
        try:
            r = self.client.get(VT_URL.format(sha256=sha256), headers=self.headers)
        except httpx.HTTPError as exc:
            self.retry_after[sha256] = self.clock() + VT_RETRY_S
            raise VtError(f"{type(exc).__name__}: {exc}") from exc
        if r.status_code == 429:
            self.blocked_until = self.clock() + 60
            raise VtRateLimited()
        if r.status_code in (401, 403):
            raise VtAuthError(f"VirusTotal answered {r.status_code}")
        if r.status_code == 404:
            return vt_summary(sha256, 404, None)
        try:
            if r.status_code != 200:
                raise ValueError(f"HTTP {r.status_code}")
            body = r.json()
            if not isinstance(body, dict):
                raise ValueError("answer is not a JSON object")
            return vt_summary(sha256, 200, body)
        except (ValueError, TypeError, AttributeError) as exc:
            self.retry_after[sha256] = self.clock() + VT_RETRY_S
            raise VtError(str(exc)[:200]) from exc


# ---------------------------------------------------------------- building enrichment


def local_enrichment(row: Any, now: datetime) -> Enrichment:
    detail = dict(row.raw or {})
    return Enrichment(
        indicator_type=row.type,
        value=row.value,
        source=row.source,
        verdict=SOURCE_VERDICT.get(row.source, "suspicious"),
        tags=list(row.tags or []),
        detail=detail,
        fetched_utc=db.iso_utc(now),
    )


def build_enrichment(
    indicators: Sequence[tuple[str, str]],
    hits: dict[tuple[str, str], Any],
    vt_cache: dict[str, tuple[dict[str, Any], datetime]],
    vt_state: str,
    now: datetime,
) -> list[Enrichment]:
    """Pure: local hits, cached VT answers, and one honest `unknown` row for each hash
    that nothing knows yet (detail.virustotal says whether a lookup is queued)."""
    out: list[Enrichment] = []
    for kind, value in indicators:
        before = len(out)
        if (kind, value) in hits:
            out.append(local_enrichment(hits[(kind, value)], now))
        if kind == "sha256" and value in vt_cache:
            summary, fetched = vt_cache[value]
            out.append(vt_enrichment(value, summary, fetched))
        if kind == "sha256" and len(out) == before:
            out.append(
                Enrichment(
                    indicator_type="sha256",
                    value=value,
                    source=SOURCE_LOCAL,
                    verdict="unknown",
                    tags=[],
                    detail={"virustotal": vt_state},
                    fetched_utc=db.iso_utc(now),
                )
            )
    return sort_enrichment(out)


def sort_enrichment(items: list[Enrichment]) -> list[Enrichment]:
    return sorted(
        items,
        key=lambda e: (
            VERDICT_ORDER.get(e.verdict, 9),
            TYPE_ORDER.get(e.indicator_type, 9),
            e.value,
            e.source,
        ),
    )


# ---------------------------------------------------------------- feed loading (DB)


@dataclass
class LoadResult:
    source: str
    rows: int = 0
    lines: int = 0
    removed: int = 0
    total: int = 0
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class _CountingLines:
    """Counts input lines and bytes; stops a zip bomb at `limit` bytes."""

    def __init__(self, text: IO[str], limit: int) -> None:
        self.text, self.limit, self.lines, self.bytes = text, limit, 0, 0
        self.comments = self.data = 0

    def legit_empty(self) -> bool:
        """A real feed with no entries: abuse.ch header comments and nothing else."""
        return self.comments > 0 and self.data == 0

    def __iter__(self) -> Iterator[str]:
        for line in self.text:
            self.lines += 1
            self.bytes += len(line)
            stripped = line.strip()
            if stripped.startswith("#"):
                self.comments += 1
            elif stripped:
                self.data += 1
            if self.bytes > self.limit:
                raise ValueError("feed file larger than NEXUS_TI_MAX_DOWNLOAD_MB")
            yield line


def open_feed_file(path: Path) -> IO[str]:
    """Text stream of a feed file; a .zip export is read from its first member."""
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic == b"PK\x03\x04":
        zf = zipfile.ZipFile(path)
        names = [n for n in zf.namelist() if not n.endswith("/")]
        if not names:
            raise ValueError("empty zip")
        return io.TextIOWrapper(zf.open(names[0]), encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace", newline="")


def load_indicators(
    engine: Engine,
    source: str,
    indicators: Iterable[Indicator],
    *,
    now: datetime,
    accumulate: bool,
    retention_days: int,
    legit_empty: Callable[[], bool] = lambda: False,
) -> LoadResult:
    """Upsert one feed in one transaction, then expire its old rows.

    Replace feeds (lab file, Feodo) keep exactly the rows of this load. Accumulating
    feeds (the 48 h 'recent' exports) keep rows for retention_days after their last
    sighting. Rows owned by the lab file are never taken over by a downloaded feed.
    A load that yields nothing while the source already has rows is refused (an HTML
    error page or an auth failure looks exactly like that), unless legit_empty() says
    the file was a real, empty feed: comment lines and no data lines.
    """
    t = db.ti_indicators
    res = LoadResult(source)
    with engine.begin() as conn:
        # One load at a time (nexus-ti and a manual ti-refresh/ti-import), so the
        # hash-list version written at the end always matches the committed list.
        conn.execute(select(func.pg_advisory_xact_lock(FEED_LOCK)))
        batch: dict[tuple[str, str], dict[str, Any]] = {}
        for ind in indicators:
            batch[(ind.type, ind.value)] = {
                "type": ind.type,
                "value": ind.value,
                "source": source,
                "first_seen": now,
                "last_seen": now,
                "tags": list(ind.tags),
                "raw": ind.raw or {},
            }
            if len(batch) >= BATCH:
                res.rows += _upsert(conn, list(batch.values()))
                batch.clear()
        if batch:
            res.rows += _upsert(conn, list(batch.values()))
        if res.rows == 0 and not legit_empty():
            existing = conn.execute(
                select(func.count()).select_from(t).where(t.c.source == source)
            ).scalar_one()
            if existing and source != SOURCE_LAB:
                raise ValueError(
                    f"{source}: download had no valid rows; keeping {existing} old rows"
                )
        cutoff = now if not accumulate else now - timedelta(days=retention_days)
        res.removed = conn.execute(
            delete(t).where(
                t.c.source == source,
                or_(t.c.last_seen.is_(None), t.c.last_seen < cutoff),
            )
        ).rowcount
        res.total = conn.execute(
            select(func.count()).select_from(t).where(t.c.source == source)
        ).scalar_one()
        update_hashlist_version(conn, now)
    return res


def _upsert(conn: Connection, rows: list[dict[str, Any]]) -> int:
    t = db.ti_indicators
    stmt = pg_insert(t).values(rows)
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=[t.c.type, t.c.value],
        set_={
            "source": ex.source,
            "tags": ex.tags,
            "raw": ex.raw,
            "last_seen": ex.last_seen,
        },
        # first_seen is kept; a lab row is never overwritten by a downloaded feed
        where=or_(t.c.source != SOURCE_LAB, ex.source == SOURCE_LAB),
    )
    conn.execute(stmt)
    return len(rows)


def update_hashlist_version(conn: Connection, now: datetime) -> str:
    """Version of GET /ti/hashes: sha256 over the sorted list (constant memory)."""
    t = db.ti_indicators
    digest = hashlib.sha256()
    count = 0
    result = conn.execute(
        select(t.c.value)
        .where(t.c.type == "sha256")
        .order_by(t.c.value)
        .execution_options(yield_per=BATCH)
    )
    for value in result.scalars():
        digest.update(value.encode() + b"\n")
        count += 1
    version = digest.hexdigest()[:16] if count else "empty"
    set_state(conn, "hashlist", {"version": version, "count": count}, now)
    return version


def set_state(conn: Connection, key: str, value: dict[str, Any], now: datetime) -> None:
    t = db.ti_state
    stmt = pg_insert(t).values(key=key, value=value, updated_utc=now)
    conn.execute(
        stmt.on_conflict_do_update(
            index_elements=[t.c.key],
            set_={"value": stmt.excluded.value, "updated_utc": now},
        )
    )


def get_state(conn: Connection, key: str) -> dict[str, Any] | None:
    return conn.execute(
        select(db.ti_state.c.value).where(db.ti_state.c.key == key)
    ).scalar_one_or_none()


def hashlist_version(conn: Connection) -> str:
    state = get_state(conn, "hashlist")
    return str(state["version"]) if state else "none"


def import_file(
    engine: Engine,
    source: str,
    path: Path,
    cfg: TiConfig,
    *,
    now: datetime | None = None,
    url: str | None = None,
) -> LoadResult:
    """Load one feed file (downloaded or copied by hand) and record its state."""
    now = now or datetime.now(UTC)
    parser, accumulate = _parser_for(source)
    limit = cfg.max_download_mb * 1024 * 1024 * 10  # decompressed text limit
    state_key = f"feed:{source}"
    try:
        with open_feed_file(path) as text:
            counted = _CountingLines(text, limit)
            res = load_indicators(
                engine,
                source,
                parser(counted),
                now=now,
                accumulate=accumulate,
                retention_days=cfg.retention_days,
                legit_empty=counted.legit_empty,
            )
            res.lines = counted.lines
    except Exception as exc:
        _record_failure(engine, state_key, url or str(path), exc, now)
        raise
    with engine.begin() as conn:
        set_state(
            conn,
            state_key,
            {
                "ok": True,
                "loaded_utc": db.iso_utc(now),
                "rows": res.rows,
                "total": res.total,
                "removed": res.removed,
                "lines": res.lines,
                "from": url or path.name,
            },
            now,
        )
    log.info(
        "feed loaded",
        extra={
            "fields": {
                "source": source,
                "rows": res.rows,
                "total": res.total,
                "removed": res.removed,
                "lines": res.lines,
            }
        },
    )
    return res


def _record_failure(
    engine: Engine, key: str, where: str, exc: Exception, now: datetime
) -> None:
    try:
        with engine.begin() as conn:
            old = get_state(conn, key) or {}
            old.update(
                {"ok": False, "error": str(exc)[:300], "failed_utc": db.iso_utc(now)}
            )
            old["from"] = where
            set_state(conn, key, old, now)
    except Exception:  # the DB itself may be the failure
        log.exception("could not record feed failure")


def _parser_for(
    source: str,
) -> tuple[Callable[[Iterable[str]], Iterator[Indicator]], bool]:
    table = {
        SOURCE_LAB: (parse_lab, False),
        SOURCE_MALWAREBAZAAR: (parse_malwarebazaar, True),
        SOURCE_FEODO: (parse_feodo, False),
        SOURCE_URLHAUS: (parse_urlhaus, True),
    }
    if source not in table:
        raise ValueError(f"unknown source {source!r}; one of {sorted(table)}")
    return table[source]


def redact(url: str, secret: str | None) -> str:
    return url.replace(secret, "***") if secret else url


MAX_REDIRECTS = 5


def download(
    url: str, dest: Path, cfg: TiConfig, client: httpx.Client | None = None
) -> int:
    """Stream url to dest with a size limit. The abuse.ch Auth-Key goes in a header and,
    where the URL template asks for it, in the path. Returns bytes written.

    Redirects are followed by hand: the Auth-Key header is sent only to the host of the
    configured URL (httpx would forward it to any host; it strips only Authorization).
    """
    key = cfg.abusech_auth_key
    real = url.replace("{auth_key}", key or "")
    origin = httpx.URL(real).host
    limit = cfg.max_download_mb * 1024 * 1024
    own = client is None
    client = client or httpx.Client(timeout=120.0)
    written = 0
    try:
        current = httpx.URL(real)
        for _ in range(MAX_REDIRECTS + 1):
            headers = {"User-Agent": USER_AGENT}
            if key and current.host == origin:
                headers["Auth-Key"] = key
            with client.stream(
                "GET", current, headers=headers, follow_redirects=False
            ) as r:
                if r.is_redirect:
                    current = current.join(r.headers["location"])
                    continue
                if r.status_code == 410:
                    raise RuntimeError(
                        "HTTP 410: abuse.ch retired this URL; use the v2 export "
                        "(see NEXUS_TI_*_URL in server/.env.example)"
                    )
                if r.status_code != 200:
                    raise RuntimeError(f"HTTP {r.status_code}")
                with open(dest, "wb") as out:
                    for chunk in r.iter_bytes():
                        written += len(chunk)
                        if written > limit:
                            raise RuntimeError(
                                "download larger than NEXUS_TI_MAX_DOWNLOAD_MB"
                            )
                        out.write(chunk)
                return written
        raise RuntimeError(f"more than {MAX_REDIRECTS} redirects")
    finally:
        if own:
            client.close()


def refresh_feed(
    engine: Engine,
    feed: Feed,
    cfg: TiConfig,
    *,
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> LoadResult | None:
    """Download and load one feed. None when skipped (needs a key that is not set)."""
    now = now or datetime.now(UTC)
    shown = redact(feed.url, cfg.abusech_auth_key)
    if "{auth_key}" in feed.url and not cfg.abusech_auth_key:
        with engine.begin() as conn:
            set_state(
                conn,
                f"feed:{feed.source}",
                {"ok": False, "skipped": "NEXUS_ABUSECH_AUTH_KEY unset", "from": shown},
                now,
            )
        return None
    with tempfile.TemporaryDirectory(prefix="nexus-ti-") as tmp:
        path = Path(tmp) / "feed"
        try:
            size = download(feed.url, path, cfg, client)
        except Exception as exc:
            msg = redact(str(exc), cfg.abusech_auth_key)
            _record_failure(
                engine, f"feed:{feed.source}", shown, RuntimeError(msg), now
            )
            log.warning(
                "feed download failed",
                extra={"fields": {"source": feed.source, "url": shown, "error": msg}},
            )
            return LoadResult(feed.source, error=msg)
        log.info(
            "feed downloaded",
            extra={"fields": {"source": feed.source, "url": shown, "bytes": size}},
        )
        try:
            return import_file(engine, feed.source, path, cfg, now=now, url=shown)
        except Exception as exc:
            msg = redact(str(exc), cfg.abusech_auth_key)
            log.warning(
                "feed load failed",
                extra={"fields": {"source": feed.source, "error": msg}},
            )
            return LoadResult(feed.source, error=msg)


def feed_due(engine: Engine, feed: Feed, cfg: TiConfig, now: datetime) -> bool:
    with engine.connect() as conn:
        state = get_state(conn, f"feed:{feed.source}")
        updated = conn.execute(
            select(db.ti_state.c.updated_utc).where(
                db.ti_state.c.key == f"feed:{feed.source}"
            )
        ).scalar_one_or_none()
    if not state or updated is None:
        return True
    if state.get("skipped"):
        return "{auth_key}" not in feed.url or bool(cfg.abusech_auth_key)
    wait = cfg.refresh_hours * 3600 if state.get("ok") else FEED_RETRY_S
    return (now - updated).total_seconds() >= wait


# ---------------------------------------------------------------- enrichment (DB)


def work_items(conn: Connection) -> list[Any]:
    """Current incident versions with no ti_enriched marker, oldest first."""
    inc, done = db.incidents, db.ti_enriched
    j = inc.outerjoin(
        done,
        and_(
            done.c.endpoint_id == inc.c.endpoint_id,
            done.c.incident_id == inc.c.incident_id,
            done.c.incident_version == inc.c.incident_version,
        ),
    )
    return conn.execute(
        select(inc.c.endpoint_id, inc.c.incident_id, inc.c.incident_version)
        .select_from(j)
        .where(done.c.incident_id.is_(None))
        .order_by(inc.c.received_at_utc, inc.c.incident_id)
    ).all()


def lookup_local(
    conn: Connection, indicators: Sequence[tuple[str, str]]
) -> dict[tuple[str, str], Any]:
    if not indicators:
        return {}
    t = db.ti_indicators
    rows = conn.execute(
        select(t.c.type, t.c.value, t.c.source, t.c.tags, t.c.raw).where(
            sa_tuple(t.c.type, t.c.value).in_(list(indicators))
        )
    ).all()
    return {(r.type, r.value): r for r in rows}


def lookup_vt_cache(
    conn: Connection, hashes: Sequence[str]
) -> dict[str, tuple[dict[str, Any], datetime]]:
    if not hashes:
        return {}
    t = db.ti_lookups
    rows = conn.execute(
        select(t.c.value, t.c.result, t.c.fetched_utc)
        .where(
            t.c.provider == SOURCE_VT,
            t.c.indicator_type == "sha256",
            t.c.value.in_(list(hashes)),
        )
        .order_by(t.c.value, t.c.fetched_utc.desc())
        .ext(distinct_on(t.c.value))
    ).all()
    return {r.value: (r.result, r.fetched_utc) for r in rows}


def write_enrichment(
    conn: Connection, item: Any, rows: Sequence[Enrichment], now: datetime
) -> None:
    """Replace the incident's enrichment with `rows` (older versions dropped too), mark
    the version done and NOTIFY. Idempotent: running it twice gives the same rows."""
    t = db.incident_enrichment
    conn.execute(
        delete(t).where(
            t.c.endpoint_id == item.endpoint_id,
            t.c.incident_id == item.incident_id,
            t.c.incident_version <= item.incident_version,
        )
    )
    if rows:
        conn.execute(
            t.insert(),
            [
                {
                    "endpoint_id": item.endpoint_id,
                    "incident_id": item.incident_id,
                    "incident_version": item.incident_version,
                    **_row_values(e),
                }
                for e in rows
            ],
        )
    stmt = pg_insert(db.ti_enriched).values(
        endpoint_id=item.endpoint_id,
        incident_id=item.incident_id,
        incident_version=item.incident_version,
        enriched_utc=now,
    )
    conn.execute(stmt.on_conflict_do_nothing())
    notify_updated(conn, item.incident_id, rows)


def _row_values(e: Enrichment) -> dict[str, Any]:
    return {
        "indicator_type": e.indicator_type,
        "value": e.value,
        "source": e.source,
        "verdict": e.verdict,
        "tags": list(e.tags),
        "detail": e.detail,
        "fetched_utc": db.parse_utc(e.fetched_utc),
    }


def notify_updated(conn: Connection, incident_id: str, rows: Sequence[Any]) -> None:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    _notify(conn, incident_id, {"enrichment": len(rows), "verdicts": counts})


def _notify(conn: Connection, incident_id: str, summary: dict[str, Any]) -> None:
    """SSE event for the dashboard: {type, id, payload_summary} (openapi /stream)."""
    payload = {
        "type": "incident.updated",
        "id": incident_id,
        "payload_summary": summary,
    }
    conn.execute(select(func.pg_notify(NOTIFY_EVENT, json.dumps(payload))))


def enrich_item(
    engine: Engine, item: Any, *, now: datetime, vt_state: str
) -> list[Enrichment] | None:
    """Enrich one incident version in one transaction. None if a newer version won."""
    inc = db.incidents
    with engine.begin() as conn:
        row = conn.execute(
            select(inc.c.document, inc.c.incident_version).where(
                inc.c.endpoint_id == item.endpoint_id,
                inc.c.incident_id == item.incident_id,
            )
        ).first()
        if row is None or row.incident_version != item.incident_version:
            return None
        indicators = extract_indicators(Incident.model_validate(row.document))
        hits = lookup_local(conn, indicators)
        vt_cache = lookup_vt_cache(conn, [v for k, v in indicators if k == "sha256"])
        rows = build_enrichment(indicators, hits, vt_cache, vt_state, now)
        write_enrichment(conn, item, rows, now)
    log.info(
        "incident enriched",
        extra={
            "fields": {
                "incident_id": item.incident_id,
                "incident_version": item.incident_version,
                "indicators": len(indicators),
                "rows": len(rows),
                "hits": sum(1 for r in rows if r.verdict != "unknown"),
            }
        },
    )
    return rows


def sweep(
    engine: Engine, *, now: datetime | None = None, vt_state: str
) -> dict[str, int]:
    now = now or datetime.now(UTC)
    with engine.connect() as conn:
        items = work_items(conn)
    counts: dict[str, int] = {}
    for item in items:
        try:
            done = enrich_item(engine, item, now=now, vt_state=vt_state)
            key = "enriched" if done is not None else "skipped"
        except DBAPIError:
            raise  # database trouble: let run() back off
        except Exception:  # one bad document never stops the loop
            log.exception(
                "enrichment failed",
                extra={"fields": {"incident_id": item.incident_id}},
            )
            key = "error"
        counts[key] = counts.get(key, 0) + 1
    return counts


VT_SOURCES = (SOURCE_LOCAL, SOURCE_LAB)  # hashes VirusTotal is asked about


def _vt_cached() -> Any:
    lk = db.ti_lookups
    return select(lk.c.value).where(
        lk.c.provider == SOURCE_VT, lk.c.indicator_type == "sha256"
    )


def vt_queue(conn: Connection, limit: int) -> list[str]:
    """Hashes with no VirusTotal answer yet, oldest first: those nothing knows
    (`local-ti unknown`) and those only the lab file knows (EICAR in the demo; the
    VirusTotal row is added beside the lab-test row). MalwareBazaar hits are already
    malicious and do not spend the daily budget. The queue is the table itself, so it
    survives restarts."""
    e = db.incident_enrichment
    return list(
        conn.execute(
            select(e.c.value)
            .where(
                e.c.source.in_(VT_SOURCES),
                e.c.indicator_type == "sha256",
                e.c.value.not_in(_vt_cached()),
            )
            .group_by(e.c.value)
            .order_by(func.min(e.c.fetched_utc), e.c.value)
            .limit(limit)
        ).scalars()
    )


def _vt_day_key(now: datetime) -> str:
    return f"vt-calls:{now.astimezone(UTC):%Y-%m-%d}"


def vt_calls_today(conn: Connection, now: datetime) -> int:
    """Requests sent to VirusTotal this UTC day, answered or not."""
    state = get_state(conn, _vt_day_key(now))
    return int(state["count"]) if state else 0


def vt_recent_calls(conn: Connection, now: datetime) -> int:
    """Requests in the last 60 s, so a restart does not refill the bucket."""
    state = get_state(conn, "vt-recent") or {}
    cutoff = now - timedelta(seconds=60)
    return sum(1 for t in state.get("times", []) if db.parse_utc(t) > cutoff)


def record_vt_attempt(engine: Engine, now: datetime, keep: int) -> None:
    """Count one request before it is sent (a timeout or 429 still costs quota)."""
    t = db.ti_state
    key = _vt_day_key(now)
    with engine.begin() as conn:
        conn.execute(select(func.pg_advisory_xact_lock(VT_LOCK)))
        count = vt_calls_today(conn, now) + 1
        set_state(conn, key, {"count": count}, now)
        recent = (get_state(conn, "vt-recent") or {}).get("times", [])
        set_state(conn, "vt-recent", {"times": [*recent, db.iso_utc(now)][-keep:]}, now)
        conn.execute(delete(t).where(t.c.key.like("vt-calls:%"), t.c.key < key))


def apply_vt_result(
    engine: Engine, sha256: str, summary: dict[str, Any], now: datetime
) -> int:
    """Cache the answer and show it in every incident that has this hash: it replaces
    a `local-ti unknown` row and sits beside a lab-test row. Returns incidents updated.
    """
    with engine.begin() as conn:
        conn.execute(
            db.ti_lookups.insert().values(
                indicator_type="sha256",
                value=sha256,
                provider=SOURCE_VT,
                result=summary,
                fetched_utc=now,
            )
        )
        n = _attach_vt(conn, vt_enrichment(sha256, summary, now))
    log.info(
        "virustotal result",
        extra={
            "fields": {
                "sha256": sha256,
                "verdict": vt_verdict(summary),
                "malicious": summary.get("malicious"),
                "incidents": n,
            }
        },
    )
    return n


def _attach_vt(conn: Connection, new: Enrichment) -> int:
    """Put `new` (a VirusTotal row) into every incident version that shows its hash
    from a VT_SOURCES row and has no VirusTotal row yet. NOTIFY each one."""
    e = db.incident_enrichment
    vt_row = e.alias("vt_row")
    has_vt = (
        select(vt_row.c.id)
        .where(
            vt_row.c.endpoint_id == e.c.endpoint_id,
            vt_row.c.incident_id == e.c.incident_id,
            vt_row.c.incident_version == e.c.incident_version,
            vt_row.c.indicator_type == "sha256",
            vt_row.c.value == e.c.value,
            vt_row.c.source == SOURCE_VT,
        )
        .exists()
    )
    holders = conn.execute(
        select(e.c.endpoint_id, e.c.incident_id, e.c.incident_version)
        .where(
            e.c.source.in_(VT_SOURCES),
            e.c.indicator_type == "sha256",
            e.c.value == new.value,
            ~has_vt,
        )
        .distinct()
    ).all()
    conn.execute(
        delete(e).where(
            e.c.source == SOURCE_LOCAL,
            e.c.indicator_type == "sha256",
            e.c.value == new.value,
        )
    )
    for h in holders:
        conn.execute(
            pg_insert(e)
            .values(
                endpoint_id=h.endpoint_id,
                incident_id=h.incident_id,
                incident_version=h.incident_version,
                **_row_values(new),
            )
            .on_conflict_do_nothing()
        )
        _notify(
            conn,
            h.incident_id,
            {"source": new.source, "value": new.value, "verdict": new.verdict},
        )
    return len(holders)


def reconcile_cached(engine: Engine) -> int:
    """Attach cached VirusTotal answers that an incident is missing. Only needed when
    an incident was enriched while that answer was being written (a race): the queue
    skips cached hashes, so the row would otherwise wait forever."""
    e = db.incident_enrichment
    vt_row = e.alias("vt_row")
    missing = (
        select(vt_row.c.id)
        .where(
            vt_row.c.endpoint_id == e.c.endpoint_id,
            vt_row.c.incident_id == e.c.incident_id,
            vt_row.c.incident_version == e.c.incident_version,
            vt_row.c.indicator_type == "sha256",
            vt_row.c.value == e.c.value,
            vt_row.c.source == SOURCE_VT,
        )
        .exists()
    )
    with engine.begin() as conn:
        hashes = list(
            conn.execute(
                select(e.c.value)
                .where(
                    e.c.source.in_(VT_SOURCES),
                    e.c.indicator_type == "sha256",
                    e.c.value.in_(_vt_cached()),
                    ~missing,
                )
                .distinct()
            ).scalars()
        )
        cache = lookup_vt_cache(conn, hashes)
        return sum(_attach_vt(conn, vt_enrichment(h, *cache[h])) for h in hashes)


def vt_step(engine: Engine, vt: VirusTotal, cfg: TiConfig, now: datetime) -> int:
    """Run the VirusTotal lookups the bucket and the daily cap allow. Returns answers."""
    with engine.connect() as conn:
        left = cfg.vt_daily_cap - vt_calls_today(conn, now)
        want = max(0, min(left, cfg.vt_per_minute))
        queue = [
            h for h in vt_queue(conn, want + len(vt.retry_after)) if not vt.waiting(h)
        ][:want]
    answers = 0
    for sha in queue:
        try:
            summary = vt.lookup(
                sha, lambda: record_vt_attempt(engine, now, cfg.vt_per_minute)
            )
        except VtError as exc:  # not cached; this hash waits, the others go on
            log.warning(
                "virustotal lookup failed",
                extra={"fields": {"sha256": sha, "error": str(exc)[:200]}},
            )
            continue
        if summary is None:
            break  # no token; the next loop continues
        answers += 1
        apply_vt_result(engine, sha, summary, now)
    return answers


def vt_wait_s(engine: Engine, vt: VirusTotal, cfg: TiConfig, now: datetime) -> float:
    """How long the loop may sleep before VirusTotal work is due (60 s when idle or
    when today's cap is used up)."""
    with engine.connect() as conn:
        if vt_calls_today(conn, now) >= cfg.vt_daily_cap:
            return SWEEP_INTERVAL_S
        queue = [
            h for h in vt_queue(conn, 1 + len(vt.retry_after)) if not vt.waiting(h)
        ]
    if not queue:
        return SWEEP_INTERVAL_S
    return min(SWEEP_INTERVAL_S, max(1.0, vt.ready_in()))


def vt_state_for(cfg: TiConfig) -> str:
    return "queued" if cfg.vt_api_key else "disabled"


# ---------------------------------------------------------------- status (for manage.py)


def status(
    engine: Engine, cfg: TiConfig, now: datetime | None = None
) -> dict[str, Any]:
    """Everything `python -m server.manage ti-status` prints."""
    now = now or datetime.now(UTC)
    t = db.ti_indicators
    with engine.connect() as conn:
        counts = dict(
            conn.execute(select(t.c.source, func.count()).group_by(t.c.source)).all()
        )
        states = {
            r.key: (r.value, r.updated_utc)
            for r in conn.execute(select(db.ti_state)).all()
        }
        queue = len(vt_queue(conn, 10_000))
        calls = vt_calls_today(conn, now)
        enriched = conn.execute(
            select(func.count()).select_from(db.ti_enriched)
        ).scalar_one()
        hits = conn.execute(
            select(func.count())
            .select_from(db.incident_enrichment)
            .where(
                db.incident_enrichment.c.verdict.in_(
                    ["malicious", "lab-test", "suspicious"]
                )
            )
        ).scalar_one()
    feeds = []
    for source in [SOURCE_LAB] + [f.source for f in cfg.feeds()]:
        state, updated = states.get(f"feed:{source}", ({}, None))
        if state.get("skipped"):
            health = f"skipped: {state['skipped']}"
        elif not state:
            health = "never loaded"
        elif state.get("ok"):
            health = "ok"
        else:
            health = f"failing: {state.get('error', '?')}"
        feeds.append(
            {
                "source": source,
                "rows": counts.get(source, 0),
                "last_load_utc": state.get("loaded_utc"),
                "age_h": (
                    round((now - updated).total_seconds() / 3600, 1)
                    if updated and state.get("loaded_utc")
                    else None
                ),
                "health": health,
            }
        )
    hl = states.get("hashlist", ({}, None))[0]
    return {
        "feeds": feeds,
        "virustotal": {
            "enabled": bool(cfg.vt_api_key),
            "calls_today": calls,
            "daily_cap": cfg.vt_daily_cap,
            "queue": queue,
        },
        "hashlist": {"version": hl.get("version", "none"), "count": hl.get("count", 0)},
        "incidents_enriched": enriched,
        "hits": hits,
    }


def format_status(s: dict[str, Any]) -> str:
    lines = [f"{'source':<16}{'rows':>9}  {'last load (UTC)':<26}{'age':>7}  health"]
    for f in s["feeds"]:
        age = f"{f['age_h']}h" if f["age_h"] is not None else "-"
        lines.append(
            f"{f['source']:<16}{f['rows']:>9}  {f['last_load_utc'] or '-':<26}{age:>7}  {f['health']}"
        )
    vt = s["virustotal"]
    lines.append(
        f"virustotal: {'on' if vt['enabled'] else 'off (NEXUS_VT_API_KEY unset)'}, "
        f"{vt['calls_today']}/{vt['daily_cap']} calls today, {vt['queue']} hashes queued"
    )
    hl = s["hashlist"]
    lines.append(f"/ti/hashes: {hl['count']} hashes, version {hl['version']}")
    lines.append(
        f"incident versions enriched: {s['incidents_enriched']}, TI hits shown: {s['hits']}"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------- process


# ---------------------------------------------------------------- preflight (ti-check)


@dataclass
class Check:
    name: str
    ok: bool | None  # None = not checked / informational warning
    detail: str


def preflight(
    engine: Engine,
    cfg: TiConfig,
    *,
    online: bool = False,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> list[Check]:
    """Everything nexus-ti needs, checked in order. Never prints a key. With online=True
    it also downloads each feed (temp file only) and looks up EICAR on VirusTotal (one
    request of the daily budget), which proves both keys work."""
    now = now or datetime.now(UTC)
    out: list[Check] = []
    try:
        check_schema(engine)
        out.append(Check("database", True, "reachable, R7 tables present"))
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        out.append(Check("database", False, str(exc)[:200]))
        return out
    try:
        with open_feed_file(cfg.lab_file) as text:
            rows = list(parse_lab(text))
        has_eicar = any(r.value == EICAR_SHA256 for r in rows)
        out.append(
            Check(
                "lab file",
                bool(rows),
                f"{cfg.lab_file}: {len(rows)} indicators"
                + (", EICAR included" if has_eicar else ", no EICAR row"),
            )
        )
    except OSError as exc:
        out.append(Check("lab file", False, f"{cfg.lab_file}: {exc.strerror}"))
    out.append(
        Check(
            "abuse.ch key",
            bool(cfg.abusech_auth_key) or None,
            (
                "set"
                if cfg.abusech_auth_key
                else "NEXUS_ABUSECH_AUTH_KEY unset: "
                "MalwareBazaar and URLhaus are skipped (add it last, then restart nexus-ti)"
            ),
        )
    )
    out.append(
        Check(
            "virustotal key",
            bool(cfg.vt_api_key) or None,
            (
                "set"
                if cfg.vt_api_key
                else "NEXUS_VT_API_KEY unset: no VirusTotal "
                "lookups (add it last, then restart nexus-ti)"
            ),
        )
    )
    st = status(engine, cfg, now)
    for f in st["feeds"]:
        ok = (
            True
            if f["health"] == "ok"
            else None if f["health"].startswith(("skipped", "never")) else False
        )
        out.append(Check(f"feed {f['source']}", ok, f"{f['rows']} rows, {f['health']}"))
    if online:
        own = client is None
        client = client or httpx.Client(timeout=20.0)
        try:
            for feed in cfg.feeds():
                out.append(_probe_feed(feed, cfg, client))
            if cfg.vt_api_key:
                out.append(_probe_vt(engine, cfg, client, now))
        finally:
            if own:
                client.close()
    return out


EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def _probe_feed(feed: Feed, cfg: TiConfig, client: httpx.Client) -> Check:
    """Download the feed to a temp file and check it parses (no database write)."""
    name = f"online {feed.source}"
    if "{auth_key}" in feed.url and not cfg.abusech_auth_key:
        return Check(name, None, "skipped: needs NEXUS_ABUSECH_AUTH_KEY")
    with tempfile.TemporaryDirectory(prefix="nexus-ti-check-") as tmp:
        path = Path(tmp) / "head"
        probe_cfg = TiConfig(
            abusech_auth_key=cfg.abusech_auth_key, max_download_mb=cfg.max_download_mb
        )
        try:
            size = download(feed.url, path, probe_cfg, client)
            parser, _ = _parser_for(feed.source)
            with open_feed_file(path) as text:
                n = sum(1 for _ in parser(text))
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            msg = redact(str(exc), cfg.abusech_auth_key)[:200]
            return Check(name, False, msg)
    if n == 0:
        return Check(name, False, f"{size} bytes but no valid rows (wrong URL or key?)")
    return Check(name, True, f"{size} bytes, {n} valid indicators")


def _probe_vt(
    engine: Engine, cfg: TiConfig, client: httpx.Client, now: datetime
) -> Check:
    """One EICAR lookup: proves the key and shows the verdict the demo will get."""
    with engine.connect() as conn:
        if vt_calls_today(conn, now) >= cfg.vt_daily_cap:
            return Check("online virustotal", None, "daily cap used up; not checked")
    vt = VirusTotal(cfg.vt_api_key or "", client, per_minute=cfg.vt_per_minute)
    try:
        summary = vt.lookup(
            EICAR_SHA256, lambda: record_vt_attempt(engine, now, cfg.vt_per_minute)
        )
    except VtAuthError as exc:
        return Check("online virustotal", False, f"{exc}: wrong NEXUS_VT_API_KEY?")
    except VtRateLimited:
        # 429 means the key was accepted but the quota is used up (often by another
        # client on the same key): not a setup failure, so a warning.
        return Check(
            "online virustotal", None, "key accepted but rate limited; try again later"
        )
    except VtError as exc:
        return Check("online virustotal", False, redact(str(exc), cfg.vt_api_key)[:200])
    if summary is None:
        return Check("online virustotal", None, "no token free; try again in a minute")
    return Check(
        "online virustotal",
        True,
        f"key works; EICAR = {vt_verdict(summary)} "
        f"({summary.get('malicious', 0)}/{summary.get('engines', 0)} engines)",
    )


def format_checks(checks: list[Check]) -> str:
    mark = {True: "OK  ", False: "FAIL", None: "WARN"}
    lines = [f"[{mark[c.ok]}] {c.name:<24} {c.detail}" for c in checks]
    bad = sum(1 for c in checks if c.ok is False)
    warn = sum(1 for c in checks if c.ok is None)
    if bad:
        lines.append(f"{bad} failed, {warn} warnings")
    elif warn:
        lines.append(f"ready; {warn} warnings (usually the keys, which go in last)")
    else:
        lines.append("all good: nexus-ti is fully ready")
    return "\n".join(lines)


REQUIRED_TABLES = (
    "ti_indicators",
    "ti_lookups",
    "incident_enrichment",
    "ti_enriched",
    "ti_state",
)


def check_schema(engine: Engine) -> None:
    """Refuse to start on a database that init-db has not upgraded for R7."""
    insp = inspect(engine)
    missing = [t for t in REQUIRED_TABLES if not insp.has_table(t)]
    if not missing and "last_seen" not in {
        c["name"] for c in insp.get_columns("ti_indicators")
    }:
        missing.append("ti_indicators.last_seen")
    if missing:
        raise RuntimeError(
            f"database is missing {missing}; run: python -m server.manage init-db"
        )


def run_once(
    engine: Engine,
    cfg: TiConfig,
    vt: VirusTotal | None,
    *,
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """One loop body: due feeds, sweep, VirusTotal. Returns what happened."""
    now = now or datetime.now(UTC)
    out: dict[str, Any] = {}
    for feed in cfg.feeds():
        if feed_due(engine, feed, cfg, now):
            res = refresh_feed(engine, feed, cfg, now=now, client=client)
            out[feed.source] = "skipped" if res is None else res.error or res.total
    out["sweep"] = sweep(
        engine, now=now, vt_state=vt_state_for(cfg) if vt else "disabled"
    )
    fixed = reconcile_cached(engine)
    if fixed:
        out["reconciled"] = fixed
    if vt is not None:
        out["vt_calls"] = vt_step(engine, vt, cfg, now)
    return out


def run(
    engine: Engine, db_url: str, cfg: TiConfig, *, max_loops: int | None = None
) -> None:
    """The nexus-ti process. Survives a database outage: logs, backs off, reconnects."""
    check_schema(engine)
    try:
        import_file(engine, SOURCE_LAB, cfg.lab_file, cfg)
    except (OSError, ValueError) as exc:  # a missing lab file must not stop the feeds
        log.error("lab indicator file not loaded: %s", exc)
    vt = (
        VirusTotal(cfg.vt_api_key, per_minute=cfg.vt_per_minute)
        if cfg.vt_api_key
        else None
    )
    if vt is None:
        log.info("virustotal off: NEXUS_VT_API_KEY unset")
    else:  # a restart must not refill the bucket after recent requests
        with engine.connect() as conn:
            vt.bucket.spend(vt_recent_calls(conn, datetime.now(UTC)))
    if not cfg.abusech_auth_key:
        log.warning(
            "NEXUS_ABUSECH_AUTH_KEY unset: abuse.ch feeds that need it are skipped"
        )
    loops, backoff = 0, 5.0
    listener: psycopg.Connection | None = None
    while max_loops is None or loops < max_loops:
        try:
            if listener is None:
                listener = psycopg.connect(_psycopg_dsn(db_url), autocommit=True)
                listener.execute(f"LISTEN {NOTIFY_INCIDENT}")
                log.info("ti listening", extra={"fields": {"channel": NOTIFY_INCIDENT}})
            try:
                result = run_once(engine, cfg, vt)
            except VtAuthError as exc:
                log.error("virustotal off: %s", exc)
                vt = None
                continue
            except VtRateLimited:
                log.warning("virustotal 429: backing off 60 s")
                result = {}
            if any(v for k, v in result.items() if k != "sweep") or result.get("sweep"):
                log.info("ti loop", extra={"fields": result})
            backoff = 5.0
            loops += 1
            if max_loops is not None and loops >= max_loops:
                break
            timeout = SWEEP_INTERVAL_S
            if vt is not None:
                timeout = vt_wait_s(engine, vt, cfg, datetime.now(UTC))
            wait_for_notify(listener, timeout)
        except (DBAPIError, psycopg.Error) as exc:
            log.error("database unavailable, retrying in %.0f s: %s", backoff, exc)
            if listener is not None:
                try:
                    listener.close()
                except Exception:
                    pass
                listener = None
            time.sleep(backoff)
            backoff = min(backoff * 2, 60.0)
    if listener is not None:
        listener.close()


def main() -> None:
    from server.config import load_settings, setup_logging

    setup_logging()
    settings = load_settings()
    engine = db.get_engine(settings.db_url)
    run(engine, settings.db_url, TiConfig.from_env())


if __name__ == "__main__":
    main()
