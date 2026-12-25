"""Offline network-to-host correlation evaluation (docs/07 section 2.3).

All inputs here are synthetic: fixture views, Core-built incidents from synthetic
events, and hand-written gateway records. None is a live or integration result.
"""

from pathlib import Path

import pytest
from nexus_eval.__main__ import main

GOLDEN = Path(__file__).parent / "data/eval/compare-golden"
GOLDEN_CASES = sorted(p.name for p in GOLDEN.iterdir() if p.is_dir())


@pytest.mark.parametrize("name", GOLDEN_CASES)
def test_compare_reports_stay_byte_identical(tmp_path, name):
    case = GOLDEN / name
    args = [
        "compare",
        "--incidents",
        str(case / "incidents.json"),
        "--manifests",
        str(case / "manifests"),
        "--out",
        str(tmp_path / "report.md"),
        "--json-out",
        str(tmp_path / "report.json"),
        "--provenance",
        {"a4b-context-kept": "replayed", "missing": "unspecified"}.get(
            name, "synthetic"
        ),
    ]
    if (case / "records.jsonl").exists():
        args[5:5] = ["--suppression-records", str(case / "records.jsonl")]
    assert main(args) == 0
    for report in ("report.md", "report.json"):
        assert (tmp_path / report).read_bytes() == (case / report).read_bytes()


def test_golden_cases_present():
    assert GOLDEN_CASES == ["a4b-context-kept", "l1", "l2", "l3", "missing"]
