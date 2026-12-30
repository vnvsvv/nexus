"""Golden `compare` cases: inputs from fixtures already in the repository and SHA-256
digests of the reports that unmodified origin/main (ada429f) wrote for them.

The test imports this module. To show that the stored digests come from ada429f, run it
against a pristine export of that commit, with that tree's code on the path:

    git archive ada429f | tar -x -C "$ADA"
    PYTHONPATH="$ADA/endpoint-linux:$ADA/endpoint-linux/tests" \\
      python3.11 -P endpoint-linux/tests/compare_golden.py --root "$ADA"

`-P` keeps this file's directory off the path, so `nexus_eval` and `test_eval_m8` are
imported from "$ADA". The printed JSON must equal compare-golden.sha256.json.
"""

import argparse
import gzip
import hashlib
import json
import sys
import tempfile
from pathlib import Path

DIGESTS = Path(__file__).parent / "data/eval/compare-golden.sha256.json"
EVAL = "endpoint-linux/tests/data/eval"


def written(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document, indent=2) + "\n")
    return path


def case_args(name: str, root: Path, work: Path) -> list[str]:
    """CLI arguments for one case. Every input is synthetic or a replayed fixture."""
    from test_eval_m8 import fixture  # the tree under test supplies the builder

    l1_manifest = root / EVAL / "l1-synthetic-manifest.json"
    records = None
    provenance = "synthetic"
    if name == "l1":
        incidents = root / "contracts/fixtures/incident_linux_l1.json"
        manifests = l1_manifest
    elif name in ("l2", "l3"):
        incident, manifest = fixture(name.upper())
        incidents = written(work / "incidents.json", [incident])
        (work / "manifests").mkdir()
        manifests = work / "manifests"
        written(manifests / "0.json", manifest)
    elif name == "a4b-context-kept":
        kept = root / EVAL / "a4b-context-kept"
        incidents = work / "incidents.json"
        incidents.write_bytes(
            gzip.decompress((kept / "incidents.json.gz").read_bytes())
        )
        manifests, records, provenance = (
            kept / "manifests",
            kept / "records.jsonl",
            "replayed",
        )
    elif name == "missing":
        incidents = written(work / "incidents.json", [])
        manifests, provenance = l1_manifest, "unspecified"
    else:
        raise ValueError(name)
    args = ["compare", "--incidents", str(incidents), "--manifests", str(manifests)]
    if records is not None:
        args += ["--suppression-records", str(records)]
    return args + [
        "--out",
        str(work / "report.md"),
        "--json-out",
        str(work / "report.json"),
        "--provenance",
        provenance,
    ]


CASES = ("a4b-context-kept", "l1", "l2", "l3", "missing")


def report_digests(name: str, root: Path, work: Path) -> dict[str, str]:
    from nexus_eval.__main__ import main

    assert main(case_args(name, root, work)) == 0, name
    return {
        report: hashlib.sha256((work / report).read_bytes()).hexdigest()
        for report in ("report.md", "report.json")
    }


def all_digests(root: Path) -> dict[str, dict[str, str]]:
    out = {}
    for name in CASES:
        with tempfile.TemporaryDirectory() as work:
            out[name] = report_digests(name, root, Path(work))
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root", type=Path, required=True, help="repository tree under test"
    )
    args = parser.parse_args()
    json.dump(
        {"cases": all_digests(args.root.resolve())},
        sys.stdout,
        indent=2,
        sort_keys=True,
    )
    print()
