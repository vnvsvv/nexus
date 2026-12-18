"""PostgreSQL schema with SQLAlchemy Core (no ORM).

The 11 tables of docs/02-CORRELATION.md section 6, plus the server-only columns needed
by the contract models (marked "ADD" below), the two composite indexes on
gateway_connections, the two server-only session tables (analysts, analyst_sessions;
R3c), the three server-only TI tables (incident_enrichment, ti_enriched, ti_state; R7),
get_engine() and create_all().
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Engine,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    func,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, TIMESTAMP

metadata = MetaData()

TS = TIMESTAMP(timezone=True)

endpoints = Table(
    "endpoints",
    metadata,
    Column("endpoint_id", Text, primary_key=True),
    Column("os", Text),
    Column("ip_addresses", ARRAY(Text)),
    Column("token_hash", Text),
    Column("last_heartbeat_utc", TS),
    Column("clock_offset_ms", Float),
    Column("agent_version", Text),
    Column("sensor_status", Text, nullable=True),  # ADD: EndpointStatus / Heartbeat
    Column("dry_run", Boolean, nullable=True),  # ADD: EndpointStatus / Heartbeat
)

incidents = Table(
    "incidents",
    metadata,
    Column("endpoint_id", Text, primary_key=True),
    Column("incident_id", Text, primary_key=True),
    Column("incident_version", Integer, nullable=False),
    Column("document", JSONB, nullable=False),  # the endpoint document, verbatim
    Column("status", Text),
    Column("severity", Text),
    Column("detected_at_utc", TS),
    Column("received_at_utc", TS),
)

incident_connections = Table(
    "incident_connections",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("endpoint_id", Text, nullable=False),
    Column("incident_id", Text, nullable=False),
    Column("connection_id", Text, nullable=False),
    Column("protocol", Text),
    Column("src_ip", INET),
    Column("src_port", Integer),
    Column("dst_ip", INET),
    Column("dst_port", Integer),
    Column("direction", Text),
    Column("first_seen_utc", TS),
    ForeignKeyConstraint(
        ["endpoint_id", "incident_id"],
        ["incidents.endpoint_id", "incidents.incident_id"],
        ondelete="CASCADE",
    ),
    UniqueConstraint("endpoint_id", "incident_id", "connection_id", name="uq_incconn"),
)

gateway_connections = Table(
    "gateway_connections",
    metadata,
    Column("gateway_connection_id", Text, primary_key=True),
    Column("protocol", Text),
    Column("orig_src_ip", INET),
    Column("orig_src_port", Integer),
    Column("orig_dst_ip", INET),
    Column("orig_dst_port", Integer),
    Column("first_seen_utc", TS, nullable=False),
    Column("last_seen_utc", TS),
    Column("ingress_interface", Text),
    Column("src_endpoint_id", Text),
    Column("dst_endpoint_id", Text),
    Column("packets_orig", BigInteger),
    Column("bytes_orig", BigInteger),
    Column("packets_reply", BigInteger),
    Column("bytes_reply", BigInteger),
    Column("state", Text, nullable=False),
    Column(
        "scope", Text, nullable=False, server_default="routed"
    ),  # ADD: GatewayConnection
    Index(
        "ix_gwconn_fwd",
        "protocol",
        "orig_src_ip",
        "orig_src_port",
        "orig_dst_ip",
        "orig_dst_port",
        "first_seen_utc",
    ),
    Index(
        "ix_gwconn_rev",
        "protocol",
        "orig_dst_ip",
        "orig_dst_port",
        "orig_src_ip",
        "orig_src_port",
        "first_seen_utc",
    ),
)

# Server-only (no contract object): one row per unbroken conntrack -E session of
# nexus-registry. The registry inserts a row when conntrack starts and moves alive_utc
# forward every few seconds while every event is being stored; any gap (conntrack exit,
# an error line such as ENOBUFS, a failed write) starts a new row. A time t is covered
# when one row has started_utc <= t and alive_utc >= t (Anas P1, "registry health marker").
registry_coverage = Table(
    "registry_coverage",
    metadata,
    Column("session_id", Text, primary_key=True),
    Column("started_utc", TS, nullable=False),
    Column("alive_utc", TS, nullable=False),
    Index("ix_regcov_span", "started_utc", "alive_utc"),
)

gateway_flows = Table(
    "gateway_flows",
    metadata,
    Column("flow_id", Text, primary_key=True),
    Column(
        "gateway_connection_id",
        Text,
        ForeignKey("gateway_connections.gateway_connection_id"),
        nullable=True,
    ),
    Column("capture_interface", Text),
    Column("duplicate_of", Text, ForeignKey("gateway_flows.flow_id"), nullable=True),
    Column("protocol", Integer),
    Column("src_ip", INET),
    Column("src_port", Integer),
    Column("dst_ip", INET),
    Column("dst_port", Integer),
    Column("first_seen_utc", TS),
    Column("last_seen_utc", TS),
    Column("features", JSONB),
    Column("feature_version", Text),
    Column("ml_label", Text),
    Column("ml_score", Float),
    Column(
        "ml_threshold", Float, nullable=True
    ),  # ADD: MLPrediction.threshold (required)
    Column(
        "ml_predicted_utc", TS, nullable=True
    ),  # ADD: MLPrediction.predicted_at_utc (required)
    Column("model_version", Text),
    Column("application_name", Text),
    Column("scope", Text, nullable=False, server_default="routed"),  # ADD: FlowRecord
    # Dedupe (flows.dedupe) and the incident view look flows up by connection.
    Index("ix_gwflows_conn", "gateway_connection_id", "first_seen_utc"),
)

incident_correlations = Table(
    "incident_correlations",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("endpoint_id", Text, nullable=False),
    Column("incident_id", Text, nullable=False),
    Column("incident_version", Integer, nullable=False),
    Column("connection_id", Text, nullable=False),
    Column(
        "gateway_connection_id",
        Text,
        ForeignKey("gateway_connections.gateway_connection_id"),
        nullable=True,
    ),
    Column("state", Text, nullable=False),
    Column("score", Float),
    Column("candidates", JSONB),
    Column("clock_offset_applied_ms", Float),
    Column(
        "updated_utc", TS
    ),  # section 5.3 says matched_at; section 6 and the contract say updated_utc
    Column("basis", Text, nullable=True),  # ADD: Correlation
    Column("note", Text, nullable=True),  # ADD: Correlation (analyst pin)
    ForeignKeyConstraint(
        ["endpoint_id", "incident_id"],
        ["incidents.endpoint_id", "incidents.incident_id"],
        ondelete="CASCADE",
    ),
    CheckConstraint(
        "state IN ('matched','ambiguous','pending','unmatched')",
        name="ck_inccorr_state",
    ),
    # One row per connection per incident version: the correlator upserts on this key,
    # so a sweep and a NOTIFY racing on the same item cannot write two rows.
    UniqueConstraint(
        "endpoint_id",
        "incident_id",
        "incident_version",
        "connection_id",
        name="uq_inccorr_item",
    ),
    Index("ix_inccorr_state", "state"),
)

network_alerts = Table(
    "network_alerts",
    metadata,
    Column("alert_id", Text, primary_key=True),
    Column("flow_id", Text, ForeignKey("gateway_flows.flow_id")),
    Column("gateway_connection_id", Text),
    Column("ml_label", Text),
    Column("ml_score", Float),
    Column("created_utc", TS),
    Column("incident_id", Text, nullable=True),
    # The correlator links alerts by connection (link_alerts); the list orders by time.
    Index("ix_netalerts_conn", "gateway_connection_id"),
)
# GET /network/alerts orders by created_utc DESC NULLS LAST: a matching index order.
Index("ix_netalerts_created", network_alerts.c.created_utc.desc().nulls_last())

# Indexes added after their table shipped (R6 V5c). metadata.create_all skips a table that
# exists, and its indexes with it, so create_all adds these one by one.
LATE_INDEXES = ("ix_gwflows_conn", "ix_netalerts_conn", "ix_netalerts_created")

ti_indicators = Table(
    "ti_indicators",
    metadata,
    Column("type", Text, primary_key=True),
    Column("value", Text, primary_key=True),
    Column("source", Text),
    Column("first_seen", TS),
    Column("tags", ARRAY(Text)),
    Column("raw", JSONB),
    # ADD (R7): last feed load that still listed this row; drives retention of the
    # accumulating "recent" exports. Added to existing databases by create_all().
    Column("last_seen", TS, nullable=True),
    Index("ix_ti_indicators_source_seen", "source", "last_seen"),
)

ti_lookups = Table(
    "ti_lookups",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("indicator_type", Text),
    Column("value", Text),
    Column("provider", Text),
    Column("result", JSONB),
    Column("fetched_utc", TS),
)

# Server-only TI tables (R7). Section 6 has no table that links an Enrichment to an
# incident; these hold the contract `Enrichment` objects per incident version.
incident_enrichment = Table(
    "incident_enrichment",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("endpoint_id", Text, nullable=False),
    Column("incident_id", Text, nullable=False),
    Column("incident_version", Integer, nullable=False),
    Column("indicator_type", Text, nullable=False),
    Column("value", Text, nullable=False),
    Column("source", Text, nullable=False),
    Column("verdict", Text, nullable=False),
    Column("tags", ARRAY(Text), nullable=False, server_default=text("'{}'")),
    Column("detail", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("fetched_utc", TS, nullable=False),
    ForeignKeyConstraint(
        ["endpoint_id", "incident_id"],
        ["incidents.endpoint_id", "incidents.incident_id"],
        ondelete="CASCADE",
    ),
    UniqueConstraint(
        "endpoint_id",
        "incident_id",
        "incident_version",
        "indicator_type",
        "value",
        "source",
        name="uq_incenr_item",
    ),
    CheckConstraint(
        "verdict IN ('malicious','suspicious','unknown','clean','lab-test')",
        name="ck_incenr_verdict",
    ),
    Index("ix_incenr_value", "indicator_type", "value"),
)

# One row per enriched incident version, so a version with no indicators is not swept again.
ti_enriched = Table(
    "ti_enriched",
    metadata,
    Column("endpoint_id", Text, primary_key=True),
    Column("incident_id", Text, primary_key=True),
    Column("incident_version", Integer, primary_key=True),
    Column("enriched_utc", TS, nullable=False),
    ForeignKeyConstraint(
        ["endpoint_id", "incident_id"],
        ["incidents.endpoint_id", "incidents.incident_id"],
        ondelete="CASCADE",
    ),
)

# Small key/value store: one row per feed (last load, counts, error) and "hashlist"
# (the version of GET /ti/hashes).
ti_state = Table(
    "ti_state",
    metadata,
    Column("key", Text, primary_key=True),
    Column("value", JSONB, nullable=False),
    Column("updated_utc", TS, nullable=False),
)

response_commands = Table(
    "response_commands",
    metadata,
    Column("command_id", Text, primary_key=True),
    Column("target_kind", Text),
    Column("endpoint_id", Text, nullable=True),
    Column("action", Text),
    Column("params", JSONB),
    Column("requested_by", Text),
    Column("created_utc", TS),
    Column("status", Text),
    Column("dry_run", Boolean, nullable=False, server_default=text("true")),
    Column("incident_id", Text, nullable=True),  # ADD: ResponseCommand
    # Server-only audit column (R8): the analyst behind a manual command. Null for the
    # shared dashboard token. requested_by keeps the contract's 'user:<name>' text.
    Column("analyst_id", BigInteger, ForeignKey("analysts.analyst_id"), nullable=True),
)

response_results = Table(
    "response_results",
    metadata,
    Column(
        "command_id", Text, ForeignKey("response_commands.command_id"), primary_key=True
    ),
    Column("executed_utc", TS),
    Column("status", Text),
    Column("detail", JSONB),
    Column("executor", Text, nullable=False),  # ADD: response_result.schema.json
)

# Server-only tables for the browser session layer (R3c). Not contract objects: the
# dashboard logs in with a cookie, endpoint agents keep their bearer tokens.
analysts = Table(
    "analysts",
    metadata,
    Column("analyst_id", BigInteger, Identity(), primary_key=True),
    Column("username", Text, nullable=False, unique=True),
    Column("password_hash", Text, nullable=False),
    Column("role", Text, nullable=False),
    Column("disabled", Boolean, nullable=False, server_default=text("false")),
    Column("failed_logins", Integer, nullable=False, server_default=text("0")),
    Column("locked_until_utc", TS, nullable=True),
    Column("created_utc", TS, nullable=False),
    Column("password_changed_utc", TS, nullable=False),
    CheckConstraint("role IN ('viewer', 'responder')", name="ck_analysts_role"),
)

analyst_sessions = Table(
    "analyst_sessions",
    metadata,
    Column("session_hash", Text, primary_key=True),  # sha256 of the cookie value
    Column(
        "analyst_id",
        BigInteger,
        ForeignKey("analysts.analyst_id"),
        nullable=False,
        index=True,
    ),
    Column("csrf_token", Text, nullable=False),
    Column("created_utc", TS, nullable=False),
    Column("last_seen_utc", TS, nullable=False),
    Column("expires_utc", TS, nullable=False),
    Column("revoked_utc", TS, nullable=True),
)


def get_engine(url: str | None = None) -> Engine:
    """Engine for `url`, or for NEXUS_DB_URL when url is None."""
    if url is None:
        from server.config import load_settings

        url = load_settings().db_url
    # hide_parameters: a failing statement's log/exception never carries the document (review N2).
    return create_engine(url, pool_pre_ping=True, hide_parameters=True)


# Columns added to tables that may already exist in a deployed database. Each statement
# is idempotent (IF NOT EXISTS), so create_all() stays safe to run repeatedly.
_UPGRADES = (
    "ALTER TABLE ti_indicators ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ",
    "CREATE INDEX IF NOT EXISTS ix_ti_indicators_source_seen"
    " ON ti_indicators (source, last_seen)",
    # R8: audit column on response_commands (analysts is created before this runs).
    "ALTER TABLE response_commands ADD COLUMN IF NOT EXISTS analyst_id BIGINT"
    " REFERENCES analysts (analyst_id)",
)


def create_all(engine: Engine) -> None:
    """Create missing tables and indexes, add missing columns. Safe to run repeatedly,
    also on a database created before an index in LATE_INDEXES existed."""
    metadata.create_all(engine, checkfirst=True)
    with engine.begin() as conn:
        for stmt in _UPGRADES:
            conn.execute(text(stmt))
    for table in (gateway_flows, network_alerts):
        for index in table.indexes:
            if index.name in LATE_INDEXES:
                index.create(engine, checkfirst=True)


def parse_utc(value: str) -> datetime:
    """Contract timestamp (ISO-8601, trailing Z) -> aware datetime."""
    if not value.endswith("Z"):
        raise ValueError("timestamp must be UTC with a trailing Z")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def iso_utc(value: datetime) -> str:
    """Aware datetime -> contract timestamp: UTC, milliseconds, trailing Z."""
    v = value.astimezone(timezone.utc)
    return v.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond // 1000:03d}Z"


# Advisory lock namespace for one gateway connection (first key of the two-int form, so it
# never collides with a single-key lock taken elsewhere). Taken by nexus-flows while it dedupes
# copies and raises the connection's alert, and by the correlator before it links that alert
# to an incident: whichever commits second sees the other's row.
CONNECTION_LOCK_NS = 0x4E58_0005  # "NX" + 5


def lock_connection(conn: Any, gateway_connection_id: str) -> None:
    """Serialize work on one gateway connection until the transaction ends."""
    conn.execute(
        select(
            func.pg_advisory_xact_lock(
                CONNECTION_LOCK_NS, func.hashtext(gateway_connection_id)
            )
        )
    )


def link_alerts(conn: Any, gateway_connection_id: str, incident_id: str) -> int:
    """Set incident_id on this connection's alerts that have none yet. Returns the count.
    Call after lock_connection, in the transaction that wrote the matched correlation.
    """
    return len(
        conn.execute(
            update(network_alerts)
            .where(
                (network_alerts.c.gateway_connection_id == gateway_connection_id)
                & network_alerts.c.incident_id.is_(None)
            )
            .values(incident_id=incident_id)
            .returning(network_alerts.c.alert_id)
        ).all()
    )


# SSE bus (api /stream forwards it): {type, id, payload_summary}. Not nexus_incident, which
# wakes the correlator and nexus-ti.
NOTIFY_EVENT = "nexus_event"


def publish_event(conn: Any, type_: str, id_: str, summary: dict[str, Any]) -> None:
    """Send one dashboard event in the caller's transaction, so it goes out only if the
    write commits. The summary keeps ids, states, labels and counts; None values are left
    out (a NOTIFY payload must stay under 8000 bytes or the whole transaction fails)."""
    payload = {
        "type": type_,
        "id": id_,
        "payload_summary": {k: v for k, v in summary.items() if v is not None},
    }
    conn.execute(select(func.pg_notify(NOTIFY_EVENT, json.dumps(payload))))


def matched_incidents(conn: Any, gateway_connection_id: str) -> list[str]:
    """Distinct incidents whose current version has a matched correlation (pinned ones
    included) on this gateway connection, sorted."""
    ic, inc = incident_correlations, incidents
    rows = conn.execute(
        select(ic.c.incident_id)
        .distinct()
        .join(
            inc,
            (inc.c.endpoint_id == ic.c.endpoint_id)
            & (inc.c.incident_id == ic.c.incident_id)
            & (inc.c.incident_version == ic.c.incident_version),
        )
        .where(
            (ic.c.gateway_connection_id == gateway_connection_id)
            & (ic.c.state == "matched")
        )
        .order_by(ic.c.incident_id)
    )
    return [r.incident_id for r in rows]
