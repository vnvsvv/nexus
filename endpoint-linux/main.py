"""NEXUS Linux endpoint: Tetragon events -> detection -> incidents sent to the gateway.

python endpoint-linux/main.py --env-file /etc/nexus/agent.env                live agent (root)
python endpoint-linux/main.py [--replay] --jsonl-out events.jsonl          events to a file, no server
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import stat
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from nexus_endpoint_core.agent import Agent
from nexus_endpoint_core.config import ConfigError, load_config
from nexus_endpoint_core.graph import format_utc
from nexus_endpoint_core.store import StoreError
from tetragon_adapter import TetragonAdapter

LOG = logging.getLogger("nexus.linux")
DEFAULT_LOG = "/var/log/tetragon/tetragon.log"
_HANDLER: logging.Handler | None = None  # set when run as a script


class PrivateDiagnostics(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        diagnostic = json.loads(record.getMessage())
        record.msg = json.dumps({"sensor": "tetragon", "reason": diagnostic["reason"]})
        record.args = ()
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


def write_jsonl(args: argparse.Namespace, tetragon_log: Path, endpoint_id: str) -> int:
    if not tetragon_log.is_file() or not os.access(tetragon_log, os.R_OK):
        LOG.error('{"error":"tetragon_export_unreadable"}')
        return 1
    excluded_fields = None if args.include_command_line else {"command_line"}
    count = 0
    try:
        adapter = TetragonAdapter(
            tetragon_log, endpoint_id=endpoint_id, follow=not args.replay
        )
        fd = os.open(args.jsonl_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with (
            os.fdopen(fd, "w", encoding="utf-8", buffering=1) as output,
            closing(adapter.events()) as events,
        ):
            for event in events:
                output.write(
                    event.model_dump_json(
                        by_alias=True, exclude_none=True, exclude=excluded_fields
                    )
                    + "\n"
                )
                count += 1
    except KeyboardInterrupt:
        LOG.info(json.dumps({"status": "interrupted", "events_written": count}))
        return 130
    except ValueError:
        LOG.error('{"error":"invalid_endpoint_id"}')
        return 1
    except FileExistsError:
        LOG.error('{"error":"output_already_exists"}')
        return 1
    except OSError as exc:
        LOG.error(json.dumps({"error": "capture_io_failed", "errno": exc.errno}))
        return 1
    LOG.info(json.dumps({"status": "complete", "events_written": count}))
    return 0


def log_exists(path: Path) -> bool:
    """False when the log does not exist yet. An existing log that cannot be read raises ``OSError``."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IsADirectoryError(0, "not a regular file")
    finally:
        os.close(fd)
    return True


def run_agent(tetragon_log: Path, endpoint_id: str | None) -> int:
    config = load_config(os_name="linux")
    if endpoint_id is not None and endpoint_id != config.endpoint_id:
        raise ConfigError("--endpoint-id differs from NEXUS_ENDPOINT_ID")
    try:
        exists = log_exists(tetragon_log)
    except OSError as exc:  # run as root: the export is readable by root only
        LOG.error(
            json.dumps({"error": "tetragon_export_unreadable", "errno": exc.errno})
        )
        return 1
    status = {"mode": "live", "endpoint_id": config.endpoint_id}
    adapter = TetragonAdapter(
        tetragon_log,
        endpoint_id=config.endpoint_id,
        start_at_end=exists,  # a log that appears later is read from its start
        on_ready=lambda: LOG.info(json.dumps({"status": "ready", **status})),
    )
    agent = Agent(adapter, config)
    previous = {
        name: signal.signal(getattr(signal, name), lambda *_: agent.stop())
        for name in ("SIGINT", "SIGTERM")
    }
    try:
        LOG.info(json.dumps({"status": "started", **status}))
        if not exists:
            LOG.info(json.dumps({"status": "waiting_for_log", **status}))
        agent.run()
    finally:
        for name, handler in previous.items():
            signal.signal(getattr(signal, name), handler)
    LOG.info(
        json.dumps(
            {
                "status": "stopped",
                "counters": dict(agent.counters()),
                "losses": adapter.losses(),
            }
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        help="settings file (NAME=value lines, see .env.example)",
    )
    parser.add_argument(
        "--tetragon-log",
        type=Path,
        help=f"Tetragon's JSONL export (default: NEXUS_TETRAGON_LOG or {DEFAULT_LOG})",
    )
    parser.add_argument(
        "--endpoint-id",
        help="endpoint slug (default: NEXUS_ENDPOINT_ID or linux-vm-01)",
    )
    parser.add_argument(
        "--jsonl-out",
        type=Path,
        help="new private HostEvent JSONL file (command lines omitted by default); no server",
    )
    parser.add_argument(
        "--replay",
        action="store_true",
        help="with --jsonl-out: stop at EOF instead of following the log",
    )
    parser.add_argument(
        "--include-command-line",
        action="store_true",
        help="retain potentially sensitive command lines for trusted local replay",
    )
    args = parser.parse_args(argv)
    if args.replay and not args.jsonl_out:
        parser.error(
            "--replay needs --jsonl-out: the live agent always follows the log"
        )
    if _HANDLER is not None:
        _HANDLER.setFormatter(
            logging.Formatter("%(message)s") if args.jsonl_out else JsonLines()
        )

    adapter_log, private = (
        logging.getLogger(TetragonAdapter.__module__),
        PrivateDiagnostics(),
    )
    adapter_log.addFilter(private)
    try:
        if args.env_file:
            read_env_file(args.env_file)
        tetragon_log = args.tetragon_log or Path(
            os.environ.get("NEXUS_TETRAGON_LOG", "").strip() or DEFAULT_LOG
        )
        if args.jsonl_out:
            endpoint_id = (
                args.endpoint_id or os.environ.get("NEXUS_ENDPOINT_ID") or "linux-vm-01"
            )
            return write_jsonl(args, tetragon_log, endpoint_id)
        return run_agent(tetragon_log, args.endpoint_id)
    except KeyboardInterrupt:
        LOG.info(json.dumps({"status": "interrupted"}))
        return 130
    except ConfigError as exc:  # names the setting, never its value
        LOG.error(json.dumps({"error": "configuration", "detail": str(exc)}))
        return 2
    except (
        StoreError
    ) as exc:  # for example StoreLocked: another agent uses the same file
        LOG.error(json.dumps({"error": "store_unusable", "type": type(exc).__name__}))
        return 1
    except OSError as exc:  # for example an unreadable env file
        LOG.error(json.dumps({"error": "io_failed", "errno": exc.errno}))
        return 1
    except ValueError as exc:
        LOG.error(
            json.dumps(
                {"error": "invalid_endpoint_id_or_rules", "type": type(exc).__name__}
            )
        )
        return 2
    finally:
        adapter_log.removeFilter(private)


if __name__ == "__main__":
    _HANDLER = logging.StreamHandler(sys.stderr)
    logging.basicConfig(level=logging.INFO, handlers=[_HANDLER])
    logging.getLogger("httpx").setLevel(logging.WARNING)
    raise SystemExit(main())
