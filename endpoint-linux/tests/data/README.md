# Tetragon replay fixtures

The `sanitized_` fixtures derive from genuine Tetragon v1.8.0 JSON exports.
The fixtures use an example hostname, regenerated base64 execution IDs, and
substitute PIDs, UIDs, paths, arguments, ports, and socket cookies. Times are
rebased while preserving event order and relative intervals. Repeated process
and parent references use the same replacement IDs throughout each capture.
The lifecycle expectation file uses the same substitutions. Keep original
exports and observation files private.

## IPv4 loopback TCP

`sanitized_tetragon_v1_8_0_tcp_connect_loopback.jsonl` contains three
`tcp_connect` records from the monitor-only policy. Each original IPv4
request returned HTTP 200, and curl and the HTTP server independently agreed
on each source port. In the fixture, the client and server use `127.0.0.1`.
The destination port is `18080`, and the substituted source ports are
`50001`, `50002`, and `50003` in capture order.
Two records share a socket cookie, and each has its own raw record.

## Process lifecycle and file permissions

`sanitized_tetragon_v1_8_0_lifecycle_file.jsonl` contains 11 records.
The companion `sanitized_tetragon_v1_8_0_lifecycle_file.expected.json`
preserves the independent subprocess observations with substituted
arguments, PIDs, and time bounds.

| Case | Independent result | Tetragon evidence |
| --- | --- | --- |
| `cat` | Read the test file and exited successfully | Exec, two read permission checks with mask `4` and return `0`, exit without `status` |
| `tee` | Wrote the test file and exited successfully | Exec, one write permission check with mask `2` and return `0`, exit without `status` |
| `python3` | Exit code 17 | Exec and exit with `status: 17` |
| `python3` | Terminated by SIGTERM | Exec and exit with `signal: "SIGTERM"` |

The read and write checks came from the monitor-only `nexus-file-access` policy.
The two read checks are distinct records that truncate to the same
millisecond. The adapter uses the envelope timestamp, which differs slightly
from the nested exit timestamp. Successful exits with omitted status have an
unset exit code in the normalized event.

## Synthetic input

`synthetic_lifecycle_and_file.jsonl` is a hand-written fixture for process
exec, file permission checks, and exit parsing.

## Recorder digest golden vectors (copy)

`recorder_golden_vectors.json` is a byte-identical copy of
`endpoint-core/tests/data/recorder_golden_vectors.json` from PR #25, commit
`c24e435213bb6cf67d80d69eefbcb48a8061ee49` (Core's suppression-record producer, interface
revision 3). SHA-256 of the file:
`5ae085ffe398b9863c8b9522ab4abc51f86bf83effc90a2ff1ea01eb61cdc6be`.

Only the data is copied, no Core code. It holds 12 positive vectors (event, canonical
JSON, digest), 5 negative ones (3 non-finite numbers, 2 lone surrogates) and 4 mismatch
ones. `test_eval_m7_digest.py` checks M7's own `nexus_eval.digest` against all 21 and
fails if the copy's SHA-256 changes. If Core changes the vectors, copy the file again and
update both hashes.
