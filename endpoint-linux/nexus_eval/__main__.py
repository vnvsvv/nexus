"""Command-line entry point for offline reconstruction comparison."""

import argparse
import json
import math
import sys
from pathlib import Path

from .compare import evaluate
from .correlation import evaluate_correlation, render_correlation
from .inputs import (
    InputError,
    InputIO,
    json_paths,
    load_incidents,
    load_runs,
    load_views,
    manifest_paths,
)
from .records import load_records
from .report import PROVENANCE, write_reports


def aliases(left: Path, right: Path) -> bool:
    if left.resolve() == right.resolve():
        return True
    return left.exists() and right.exists() and left.samefile(right)


def diagnostic(message: str) -> None:
    print(json.dumps({"level": "error", "message": message}), file=sys.stderr)


def tolerance(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number of seconds") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("expected a finite number above 0")
    return value


def check_outputs(args: argparse.Namespace, inputs: list[Path]) -> None:
    if aliases(args.out, args.json_out):
        raise InputError("OUTPUT_COLLISION: the two report paths must be distinct")
    for output in (args.out, args.json_out):
        if any(aliases(output, path) for path in inputs):
            raise InputError("OUTPUT_COLLISION: report path refers to an input file")
        if output.is_dir():
            raise InputIO("OUTPUT_IO: a report path refers to a directory")


def run_correlation(args: argparse.Namespace) -> int:
    """Same input checks, diagnostics and exit codes as compare."""
    try:
        view_paths = json_paths(args.views, "INVALID_VIEW", "views")
        paths = manifest_paths(args.manifests)
        check_outputs(args, [*view_paths, *paths])
        sources, views = load_views(view_paths)
        runs = load_runs(paths)
        report = evaluate_correlation(
            runs,
            views,
            sources,
            [run.source for run in runs],
            args.provenance,
            args.time_tolerance_seconds,
        )
        write_reports(report, args.out, args.json_out, render_correlation)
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
    correlation = commands.add_parser(
        "correlation",
        help="score saved server incident views against scenario manifests (docs/07 2.3)",
    )
    correlation.add_argument(
        "--views",
        type=Path,
        required=True,
        help="saved GET /incidents/{id} views: one file (object or list) or a directory",
    )
    correlation.add_argument("--manifests", type=Path, required=True)
    correlation.add_argument(
        "--time-tolerance-seconds",
        type=tolerance,
        required=True,
        help="allowed gateway first-seen distance from the manifest window (required)",
    )
    correlation.add_argument("--out", type=Path, required=True, help="Markdown output")
    correlation.add_argument("--json-out", type=Path, required=True)
    correlation.add_argument(
        "--provenance", choices=tuple(PROVENANCE), default="unspecified"
    )
    args = parser.parse_args(argv)
    if args.command == "correlation":
        return run_correlation(args)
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
