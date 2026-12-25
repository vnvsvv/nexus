# Golden `compare` reports

Each folder holds `compare` inputs (`incidents.json`, `manifests/`, optionally
`records.jsonl`) and the `report.md` / `report.json` that **unmodified `origin/main`
at `ada429f`** wrote for them on 2026-12-25 (Python 3.11.18), before the
`correlation` command was added. `test_eval_correlation.py` re-runs `compare` on
the same inputs and requires byte-identical reports, so a change to shared
`nexus_eval` code cannot silently change `compare` output.

All inputs are synthetic or replayed test data, not live results:

| Folder | Inputs | Provenance flag |
|---|---|---|
| `l1` | `contracts/fixtures/incident_linux_l1.json` + `l1-synthetic-manifest.json` | `synthetic` |
| `l2`, `l3` | incidents built by Core from `test_eval_m8.fixture()` synthetic events | `synthetic` |
| `a4b-context-kept` | `../a4b-context-kept` (decompressed) with its records | `replayed` |
| `missing` | no incident, L1 manifest | `unspecified` |

Regenerate only when `compare` output is meant to change, and say so in the commit.
