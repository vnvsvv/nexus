"""Export the minimal G2 NOISE inputs from one read-only PostgreSQL snapshot."""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from ml.lab import noise_run, read, utc


def stamp(value: datetime | str) -> str:
    dt = utc(value) if isinstance(value, str) else value
    if dt.utcoffset() is None:
        raise ValueError("missing timestamp offset")
    return (
        dt.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def export(conn, manifest: dict, output: Path) -> dict:
    """Caller owns a fresh transaction. Only the NOISE input columns leave the DB."""
    noise_run(manifest, [], [])  # Reuse the scenario, UTC and duration gates.
    endpoint = manifest["endpoint_id"]
    bounds = (utc(manifest["start_utc"]), utc(manifest["end_utc"]))
    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    missing = conn.execute(
        """SELECT EXISTS (SELECT 1 FROM network_alerts WHERE created_utc IS NULL)
          OR EXISTS (SELECT 1 FROM incidents WHERE endpoint_id = %s AND detected_at_utc IS NULL)""",
        (endpoint,),
    ).fetchone()[0]
    if missing:
        raise ValueError("missing timestamp prevents verifying the window")

    alert_window = "FROM network_alerts WHERE created_utc >= %s AND created_utc < %s"
    incident_window = """FROM incidents WHERE detected_at_utc >= %s
        AND detected_at_utc < %s AND endpoint_id = %s"""
    counts = (
        conn.execute("SELECT count(*) " + alert_window, bounds).fetchone()[0],
        conn.execute(
            "SELECT count(*) " + incident_window, (*bounds, endpoint)
        ).fetchone()[0],
    )
    alerts = [
        {"alert_id": key, "created_utc": stamp(when)}
        for key, when in conn.execute(
            "SELECT alert_id, created_utc "
            + alert_window
            + " ORDER BY created_utc, alert_id",
            bounds,
        )
    ]
    incidents = [
        {"endpoint_id": endpoint, "incident_id": key, "detected_at_utc": stamp(when)}
        for key, when in conn.execute(
            "SELECT incident_id, detected_at_utc "
            + incident_window
            + " ORDER BY detected_at_utc, incident_id",
            (*bounds, endpoint),
        )
    ]
    result = noise_run(manifest, alerts, incidents)
    if counts != (result["alerts"], result["endpoint_incidents"]):
        raise ValueError("database counts disagree with distinct NOISE records")
    output.mkdir(mode=0o700, exist_ok=False)
    # Write the verified result last so a partial export cannot look complete.
    for name, data in (
        ("alerts", alerts),
        ("incidents", incidents),
        ("result", result),
    ):
        with (output / f"{name}.json").open("x", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, allow_nan=False)
            handle.write("\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("output", type=Path, help="new private directory")
    args = parser.parse_args()
    if not os.environ.get("PGSERVICE"):
        parser.error("set PGSERVICE to the gateway's read-only PostgreSQL service name")
    try:
        import psycopg
    except ImportError:
        parser.error("use the gateway Python environment with psycopg installed")
    try:
        manifest = read(args.manifest)
        with psycopg.connect(connect_timeout=10) as conn:
            result = export(conn, manifest, args.output)
        print(json.dumps(result, indent=2))
    except psycopg.Error as error:
        parser.error(
            f"database export failed ({type(error).__name__}). Check the read-only service and schema."
        )
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
