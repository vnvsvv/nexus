"""NEXUS Windows endpoint: Sysmon events -> detection -> incidents sent to the gateway.

    python endpoint-windows/main.py --env-file C:\\ProgramData\\nexus\\agent.env          live agent (elevated)
    python endpoint-windows/main.py --replay-xml DIR --env-file ...                     saved events, then stop
    python endpoint-windows/main.py [--replay-xml DIR] --jsonl-out events.jsonl         events to a file, no server
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from nexus_endpoint_core.agent import Agent
from nexus_endpoint_core.config import ConfigError, load_config
from nexus_endpoint_core.graph import format_utc
from nexus_endpoint_core.store import StoreError

from windows_adapter import SysmonAdapter, xml_files
from windows_event_log import EventLogChannel

LOG = logging.getLogger("nexus.windows")
_ALLOWED = ("sensor", "reason", "sensor_event_id", "counter", "total")
_OPEN_ERRORS = {5: "access_denied_run_elevated", 15007: "sysmon_channel_not_found"}


def utc_now() -> datetime:
    return datetime.now(UTC)


class PrivateDiagnostics(logging.Filter):
    """Lets only the known, content-free fields of an adapter diagnostic through."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            diagnostic = json.loads(record.getMessage())
            kept = {key: diagnostic[key] for key in _ALLOWED if key in diagnostic}
        except (ValueError, TypeError):
            kept = {"sensor": "sysmon", "reason": "unstructured_diagnostic"}
        record.msg, record.args = json.dumps(kept), ()
        record.exc_info = record.exc_text = None
        return True


class JsonLines(logging.Formatter):
    """One JSON object per line. An exception is named by its type only: its text may quote event content."""

    def format(self, record: logging.LogRecord) -> str:
        line = {
            "time": format_utc(datetime.fromtimestamp(record.created, UTC)),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info and record.exc_info[0]:
            line["exception"] = record.exc_info[0].__name__
        return json.dumps(line)


def read_env_file(path: Path) -> None:
    """``NAME=value`` lines into the environment. A variable that is already set wins. Values are taken literally."""
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator or not name.strip().startswith("NEXUS_"):
            raise ConfigError(f"env file line {number}: expected NEXUS_NAME=value")
        os.environ.setdefault(name.strip(), value.strip())


def write_jsonl(adapter: SysmonAdapter, path: Path, include_command_line: bool) -> None:
    excluded = None if include_command_line else {"command_line"}
    with path.open("x", encoding="utf-8", buffering=1, newline="\n") as output:
        for event in adapter.events():
            output.write(event.model_dump_json(by_alias=True, exclude_none=True, exclude=excluded) + "\n")


def run_agent(adapter: SysmonAdapter) -> None:
    config = load_config(os_name="windows")
    if config.endpoint_id != adapter.endpoint_id:
        raise ConfigError("NEXUS_ENDPOINT_ID changed while starting")
    replay = ReplayControl(adapter) if adapter.replayed else None
    agent = Agent(adapter, config, clock=replay.clock if replay else utc_now)
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: agent.stop())
    if replay:
        replay.start(agent)
    mode = "replay" if replay else "live"
    LOG.info(json.dumps({"status": "started", "mode": mode, "endpoint_id": config.endpoint_id}))
    agent.run()
    LOG.info(json.dumps({"status": "stopped", "counters": dict(agent.counters()), "losses": adapter.losses()}))


class ReplayControl:
    """Event time while saved events are processed (so nothing expires early), then real time, which closes the
    incidents; stops the agent once everything was delivered."""

    def __init__(self, adapter: SysmonAdapter) -> None:
        self._adapter = adapter
        self._agent: Agent | None = None
        self._processed = threading.Event()

    def clock(self) -> datetime:
        newest = self._agent.graph.latest_event_time if self._agent is not None else None
        return newest if newest is not None and not self._processed.is_set() else utc_now()

    def start(self, agent: Agent) -> None:
        self._agent = agent
        threading.Thread(target=self._watch, args=(agent,), name="nexus-replay", daemon=True).start()

    def _watch(self, agent: Agent) -> None:
        def handled() -> int:
            counters = agent.counters()
            return sum(counters.get(name, 0) for name in ("events_processed", "events_rejected", "event_errors"))

        while not (self._adapter.finished and handled() >= self._adapter.emitted):
            time.sleep(0.1)
        self._processed.set()
        time.sleep(3)  # a few loop turns: the closing versions reach the store
        while agent.stats().store.pending:
            time.sleep(0.2)
        agent.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", type=Path, help="settings file (NAME=value lines, see .env.example)")
    parser.add_argument("--replay-xml", type=Path, help="read saved Sysmon XML (a folder or a file) instead of the log")
    parser.add_argument("--jsonl-out", type=Path, help="write HostEvents to this NEW file; no detection, no server")
    parser.add_argument("--include-command-line", action="store_true", help="keep command lines in --jsonl-out")
    args = parser.parse_args(argv)

    adapter_log, private = logging.getLogger(SysmonAdapter.__module__), PrivateDiagnostics()
    adapter_log.addFilter(private)
    channel = None
    try:
        if args.env_file:
            read_env_file(args.env_file)
        if args.replay_xml:
            if not args.replay_xml.exists():
                raise ConfigError("--replay-xml does not exist")
            records = xml_files(args.replay_xml)
        else:
            channel = EventLogChannel()
            records = channel.records()
        endpoint_id = os.environ.get("NEXUS_ENDPOINT_ID", "").strip() or "windows-vm-01"
        adapter = SysmonAdapter(records, endpoint_id, replayed=bool(args.replay_xml))
        if args.jsonl_out:
            write_jsonl(adapter, args.jsonl_out, args.include_command_line)
            LOG.info(json.dumps({"status": "complete", "events_written": adapter.emitted, "losses": adapter.losses()}))
        else:
            run_agent(adapter)
    except KeyboardInterrupt:
        LOG.info(json.dumps({"status": "interrupted"}))
        return 130
    except ConfigError as exc:  # names the setting, never its value
        LOG.error(json.dumps({"error": "configuration", "detail": str(exc)}))
        return 2
    except FileExistsError:
        LOG.error(json.dumps({"error": "output_already_exists"}))
        return 1
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        LOG.error(json.dumps({"error": _OPEN_ERRORS.get(code, "io_failed"), "winerror": code, "errno": exc.errno}))
        return 1
    except StoreError as exc:  # for example StoreLocked: another agent uses the same file
        LOG.error(json.dumps({"error": "store_unusable", "type": type(exc).__name__}))
        return 1
    except ValueError as exc:
        LOG.error(json.dumps({"error": "invalid_endpoint_id_or_rules", "type": type(exc).__name__}))
        return 2
    finally:
        adapter_log.removeFilter(private)
        if channel is not None and args.jsonl_out:
            channel.close()  # with the agent, the reader thread may still be waiting on it: the process ends anyway
    return 0


if __name__ == "__main__":
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLines())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    logging.getLogger("httpx").setLevel(logging.WARNING)
    raise SystemExit(main())
