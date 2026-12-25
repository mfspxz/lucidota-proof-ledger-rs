# C5 TRACE integration receipt — proof-ledger (6 slots, 2026-12-24)

No NIM fired. Source: nim-third-1000 quarantine/results.jsonl usable TRACE, mapped to C5
slots by ledger source_job; binding re-verified per slot by job id across ledger, calls.csv,
binding-manifest (staged sha recomputed), staged prompt Job ID + Registry identity
(row/registry_id/owner), and content job_id/registry_id — see probe. Adjudication vs full
local source (transport/production anchor + source-mechanism anchor per slot); excerpt-bound
CUSTODY_BLOCKED resolved where full source exists. Cargo deferred: MemAvailable <800MB
build floor at probe time; python probe is the test artifact for this lane.

Probe: `nim296-receipts/probe_c5_trace_proof_ledger.py --self-test` (negative controls: permuted row, bogus anchor).

| slot | job | adjudication | status | blocker/residual |
|---|---|---|---|---|
| C5-R042 | LUC-NIM-1000-0043 | PROVEN | integrated | libc_fsync |
| C5-R043 | LUC-NIM-1000-0062 | PROVEN | integrated | hmac |
| C5-R044 | LUC-NIM-1000-0063 | PROVEN | integrated | float |
| C5-R045 | LUC-NIM-1000-0064 | PROVEN | integrated | duplicate |
| C5-R046 | LUC-NIM-1000-0065 | PROVEN | integrated | FallbackFull |
| C5-R047 | LUC-NIM-1000-0066 | PROVEN | integrated | manifest |

Totals: {'integrated': 6} adjudication {'PROVEN': 6}.
