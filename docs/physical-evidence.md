# Reviewing an isolated lab run

The offline reviewer reads a signed folder, an independently trusted public
key, a candidate image and two expected source revisions. It has no network
client or deployment command. Keep an operational router out of these tests.
A VM result, local CPU measurement or generated fixture cannot qualify a
physical router.

Run the catalogue before the experiment. Use the approved specification for
the actual assertions and test fixtures. The T12 indices follow its 25 rows
in order. Exclude the optional remote adapter from this first release.

~~~sh
python3 -m qualification.acceptance catalogue
python3 -m qualification.acceptance verify "$BUNDLE" \
  --public-key "$LAB_PUBLIC_KEY" --image "$IMAGE" \
  --agent "$AGENT_COMMIT" --lanrith "$LANRITH_COMMIT"
~~~

A nonzero result blocks approval. A successful result reports
`evidence_complete` for the submitted materials. The reviewer verifies
integrity, completeness and the numerical gates. The people signing the
measurements remain responsible for checking isolation, the independent
oracle, packet capture quality and the accuracy of the signed inventory.
Keep earlier failures with the original candidate. A subsequent run cannot
erase a violation.

## Signed inventory

Use a flat private directory with short ASCII file names. Store deterministic
UTF-8 JSON, integer quantities and complete hashes. Use lowercase hex for
SHA-256 and the full 40-digit commit IDs. A file record has the fields
`file` and `sha256`. For the two nested object fingerprints, use SHA-256 over
the ASCII bytes of Python's
`json.dumps(value, sort_keys=True, separators=(",", ":"))`.
The detached `manifest.sig` covers the exact bytes of `manifest.json`.
Use the lab's independently provisioned signing key and OpenSSL SHA-256
detached signatures. Keep keys outside the results folder.

The top level of `manifest.json` contains the following fields.

| Field | Contract |
| --- | --- |
| `schema` | Integer 1 |
| `inventory` | One file record per name in `ENVIRONMENT` in `qualification/acceptance.py` |
| `profile` | Locked parameters and inventory fingerprint |
| `vm`, `isolated_lab` | Independent run records, VM first |
| `runs` | The six halves in chronological order followed by the soak |
| `approvals` | AC01 through AC19, each explicitly reviewed and signed as `pass` |

Before any tests, record hardware model, minimum RAM and CPU, NICs and
firmware, accelerator and offload settings, router image, kernel and package
builds, source trees and toolchain. Record the previous image and tested
rollback path, owner rules with order, enabled services, routed interfaces,
NAT mappings, exact NAS and provider models and versions, session rate,
packet and flow mix, update timeline, capacity limits, calibration and
capture points. Use synthetic identities and protect the captures. Keep
private keys, passwords, credential payloads and operational network data
out of the bundle.

The profile contains `architecture` set to `amd64`, `isolated` set to true,
`agent`, `lanrith`, `image_sha256`, `inventory_sha256`, `timeline_sha256`,
`warmup_ns`, `withdrawal_ns`, `sample_seconds`, `recovery_seconds`,
`conntrack_capacity`, `ordinary_reserve`, `ceilings` and `recovered`.
Lock the timeline digest to the replayed traffic, updates and session
schedule. Use the same clock and capture points for all runs. Specify every
resource in `RESOURCES` in `qualification/performance.py`. Set recovery
thresholds for `queue_depth` and `transient_entries` below the ceilings.
Reserve ordinary connection state even at peak occupancy. The sampling
interval must divide 86,400 seconds and be at most 60 seconds.

The first owner profile caps dynamic admissions at 8,192 concurrent
connections. Keep `dynamic_flows` at or below that value and at or below
`total_conntrack`. Provide at least 8,192 ordinary slots in addition to
the larger of the declared tracking ceiling and the owner admission cap.
A smaller experimental workload cannot waive this platform requirement.
A model with higher demand requires a correspondingly larger reserve.

Each stage has `start_ns`, `finish_ns`, `profile_sha256`, `violations` and
`evidence`. Use a common experiment timeline for these boundaries and the
run windows. Provide a distinct file record for each of the following.

| Evidence | Contents |
| --- | --- |
| `baseline`, `topology` | Disabled reference for each configuration, rules, interfaces, routes, listeners and relevant foreign state |
| `inputs` | Synthetic identities, configuration hashes, exact input timeline and seeds |
| `packet_results` | Expected decisions, actual inbound and delivered sequences, return path, positive controls and connection IDs |
| `state_diffs`, `timings` | Before and after observations, clock uncertainty, latency distributions, failures and recovery |
| `skips` | JSON list of missing mandatory tests, empty for a pass |
| `verdicts` | JSON object keyed first by procedure and then by its catalogue case |

Each case records `result`, positive counts for `observations` and
`controls`, counts for `failed_attempts` and `inconclusive`, and a nonempty
`evidence_ref` into the stage's retained measurements. Report control
observations during denials. A timeout alone is inconclusive. The
`violations` object records every field in `VIOLATIONS`, including capture
loss and wrong decisions. Every count must be zero.

## T11 captures

Record the common unrelated traffic on both sides after an equal warm-up.
Each half has `mode`, `pair` (1–3), `warmup_ns`, `start_ns`,
`duration_ns` (exactly 1,800 seconds), `profile_sha256`, `timeline_sha256`,
the capture `file` and `sha256`, `sent`, `received`, `payload_bytes` and
`violations`. Record actual delivered payload for the full window. Reserve
continuous unrelated control traffic in the workload so every second has
observations. Keep the raw captures as well as the joined results.

Each `.bin` file contains one consecutive big-endian `!QQQI` record per
matched packet, starting at sequence one. Record ingress and delivery
nanoseconds relative to the measurement window and payload bytes. Order by
ingress time. Investigate any missing sequence, reset, boundary ambiguity or
capture loss before submission. The evaluator scans twice, computes the
exact nearest-rank p99 with bounded memory, and compares each pair using
integer arithmetic. It reports the payload bits and exact time denominator.

The last run uses `pair` zero, `mode` enforce and a 24-hour duration. It
contains the same warm-up, start, duration, profile and file fields.
Store one UTF-8 JSON object per interval in a newline-terminated `.jsonl`
file. Include `start_s` from zero with no gaps, `sent`, `received`,
`payload_bytes`, `p99_ns`, `withdrawals`, `max_withdrawal_ns`,
`rule_changes`, `session_changes`, `provider_online`, `violations` and peak
`resources`. Include source loss and recovery, normal operation before and
after, steady churn, queue drain and transient cleanup. Choose a sampling
period short enough to observe the declared recovery time. Preserve
per-withdrawal timestamps alongside the summaries.

See `qualification/test_acceptance.py` for an executable synthetic format
example, exact-boundary tests and deliberately invalid submissions.
