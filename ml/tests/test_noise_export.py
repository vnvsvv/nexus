"""Exercise the noise exporter on synthetic records, without gateway access."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


@pytest.fixture
def exporter(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]))
    from ml import noise_export

    return noise_export


START = datetime(2026, 12, 25, 10, tzinfo=timezone.utc)
END = START + timedelta(hours=1, seconds=8)
RUN = dict(
    scenario="NOISE",
    endpoint_id="win",
    start_utc=START.isoformat(),
    end_utc=END.isoformat(),
)


class Snapshot:
    """Run the actual selection SQL with SQLite, adapting only PostgreSQL syntax."""

    def __init__(self, conn):
        self.conn = conn
        self.started = False

    def execute(self, sql, params=()):
        if sql.startswith("SET TRANSACTION"):
            assert "REPEATABLE READ" in sql and "READ ONLY" in sql
            self.started = True
            return
        assert self.started
        assert sql.lstrip().startswith("SELECT")
        args = [v.isoformat() if isinstance(v, datetime) else v for v in params]
        return self.conn.execute(sql.replace("%s", "?"), args)


@pytest.fixture
def db():
    connection = sqlite3.connect(":memory:")
    connection.executescript("""
        CREATE TABLE network_alerts(alert_id TEXT, created_utc TEXT, incident_id TEXT);
        CREATE TABLE incidents(endpoint_id TEXT, incident_id TEXT, detected_at_utc TEXT);
    """)
    yield connection
    connection.close()


def test_export_includes_every_link_state_and_overrun(db, tmp_path, exporter):
    data = [(str(i), START.isoformat(), "i" if i % 2 else None) for i in range(601)]
    data += [
        ("early", (START - timedelta(milliseconds=1)).isoformat(), None),
        ("late", (END - timedelta(milliseconds=1)).isoformat(), None),
        ("boundary", END.isoformat(), "i"),
    ]
    db.executemany("INSERT INTO network_alerts VALUES (?,?,?)", data)
    db.executemany(
        "INSERT INTO incidents VALUES (?,?,?)",
        [
            ("win", "i", START.isoformat()),
            ("lin", "other", START.isoformat()),
            ("win", "end", END.isoformat()),
        ],
    )
    path = tmp_path / "run"
    result = exporter.export(Snapshot(db), RUN, path)
    assert result["alerts"] == 602 and result["endpoint_incidents"] == 1
    assert result["seconds"] == 3608
    alerts, incidents = (
        json.loads((path / name).read_text())
        for name in ("alerts.json", "incidents.json")
    )
    assert {a["alert_id"] for a in alerts} == {str(i) for i in range(601)} | {"late"}
    assert exporter.noise_run(RUN, alerts, incidents) == result
    assert json.loads((path / "result.json").read_text()) == result
    with pytest.raises(FileExistsError):
        exporter.export(Snapshot(db), RUN, path)


def test_empty_snapshot(db, tmp_path, exporter):
    result = exporter.export(Snapshot(db), RUN, tmp_path / "run")
    assert result["alerts"] == result["endpoint_incidents"] == 0


def test_undated_rows_and_duplicate_ids_fail_closed(db, tmp_path, exporter):
    out = tmp_path / "run"
    db.execute("INSERT INTO network_alerts VALUES ('a',NULL,NULL)")
    with pytest.raises(ValueError, match="timestamp"):
        exporter.export(Snapshot(db), RUN, out)
    db.execute("UPDATE network_alerts SET created_utc=?", (START.isoformat(),))
    db.execute("INSERT INTO network_alerts SELECT * FROM network_alerts")
    with pytest.raises(ValueError, match="count"):
        exporter.export(Snapshot(db), RUN, out)
    assert not out.exists()


def test_manifest_checked_before_query(tmp_path, exporter):
    with pytest.raises(ValueError, match="NOISE"):
        exporter.export(None, dict(RUN, scenario="L1"), tmp_path / "run")
    with pytest.raises(ValueError, match="30 to 60"):
        exporter.export(
            None,
            dict(RUN, end_utc=(END + timedelta(seconds=10)).isoformat()),
            tmp_path / "run",
        )
