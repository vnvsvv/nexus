"""Command-line entry point for offline reconstruction comparison."""

import argparse
import json
import sys
from pathlib import Path

from .compare import evaluate
from .inputs import InputError, InputIO, load_incidents, load_runs, manifest_paths
from .records import load_records
from .report import PROVENANCE, write_reports


def aliases(left: Path, right: Path) -> bool:
    if left.resolve() == right.resolve():
        return True
    return left.exists() and right.exists() and left.samefile(right)


def diagnostic(message: str) -> None:
    print(json.dumps({"level": "error", "message": message}), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexus-eval", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    compare = commands.add_parser(
        "compare", help="compare incidents with offline scenario manifests"
    )
    compare.add_argument("--incidents", type=Path, required=True)
    compare.add_argument("--manifests", type=Path, required=True)
    compare.add_argument(
        "--suppression-records",
        type=Path,
        help="optional Core suppression records (JSON lines, lab evaluation only)",
    )
    compare.add_argument("--out", type=Path, required=True, help="Markdown output")
    compare.add_argument("--json-out", type=Path, required=True)
    compare.add_argument(
        "--provenance", choices=tuple(PROVENANCE), default="unspecified"
    )
    args = parser.parse_args(argv)
    try:
        paths = manifest_paths(args.manifests)
        if aliases(args.out, args.json_out):
            raise InputError("OUTPUT_COLLISION: the two report paths must be distinct")
        for output in (args.out, args.json_out):
            inputs = [args.incidents, *paths]
            if args.suppression_records is not None:
                inputs.append(args.suppression_records)
            if any(aliases(output, path) for path in inputs):
                raise InputError(
                    "OUTPUT_COLLISION: report path refers to an input file"
                )
            if output.is_dir():
                raise InputIO("OUTPUT_IO: a report path refers to a directory")
        source, incidents = load_incidents(args.incidents)
        runs = load_runs(paths)
        records = (
            load_records(args.suppression_records)
            if args.suppression_records is not None
            else None
        )
        report = evaluate(runs, incidents, source, args.provenance, records)
        write_reports(report, args.out, args.json_out)
    except InputError as exc:
        diagnostic(str(exc))
        return 2
    except InputIO as exc:
        diagnostic(str(exc))
        return 3
    except OSError as exc:
        diagnostic(f"FILESYSTEM_IO: could not access a report path ({exc.strerror})")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
