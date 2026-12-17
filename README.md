# Indicator Review Tracker

An offline CLI for sorting **synthetic** indicator observations into a reproducible
triage queue. It does not query DNS or threat feeds, scan devices, fetch URLs,
contact services, create firewall rules, or declare compromise. Use the included
fixture or made-up data only; there is no encryption or access control.

Requires Python 3.10+ and no external packages.

## Walk through the example

```sh
python indicator_review.py review.example.json --as-of 2026-12-16T10:00:00Z
python indicator_review.py review.example.json --as-of 2026-12-16T10:00:00Z --format json
python -m unittest -v
```

Expected counts at 10:00 UTC: **1 allowlist conflict, 1 prioritize, 1 review, 2
inactive**. The JSON preserves each diagnostic record ID, its source label,
confidence and time status. Domain case and a terminal dot are normalized; IP
addresses use canonical spelling; SHA-256 hex is case-insensitive.

- **Allowlist conflict:** An active observation overlaps a currently approved
  exact-match exception. Check the exception’s scope and rationale manually.
  It is not hidden or automatically treated as harmless.
- **Prioritize:** At least two distinct active source labels and a highest active
  confidence of 80 or more. This is a practice heuristic, not a claim the
  sources are independent or that the indicator means compromise.
- **Review:** Active evidence but not enough for prioritize, with no active
  exception. Repeated reports from one source count as one source.
- **Inactive:** No active evidence. Retains expired and future records for audit.

Input is one local JSON object with `observations` and `allowlist` arrays. Use
`kind` values `domain`, `ip`, or `sha256`. Names must be under `.example`,
IP addresses must be in documentation ranges, and hashes must contain exactly
64 hex characters. Observation IDs and source labels are short fixture
identifiers, not URLs. Confidence is an integer 0–100. Both timestamp intervals
are start-inclusive and end-exclusive; offsets are normalized to UTC.
A report exits 0 even when it flags conflicts; malformed input exits 2 before
it outputs a report.

## Try it yourself

Rerun with `--as-of 2026-12-16T11:00:00Z`. The exception expires at the same
time the `later.example` observation starts: expect **0 conflicts, 1 prioritize,
3 review, 1 inactive**. Identify which two rows changed and explain why the
already-expired IPv6 record did not. Then copy the fixture and give the two
`relay-test.example` observations the same source label: it should move from
prioritize to review even though its highest confidence stays 92.
