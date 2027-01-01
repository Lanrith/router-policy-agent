# Qualifying the Rust policy agent

A production decision belongs to a specific image, owner profile, minimum
router, provider and NAS inventory. Keep the signed image and rollback
candidate together. Run the software and VM procedures first. A normal
router, its access points and its clients must stay out of the experiment.

Use the [test plan](policy-agent-specification.md#10-test-plan) for the
assertions and [operator guide](operations.md) for the contracts. Run
`make catalogue` for the exact case identifiers and AC dependencies.
Treat every case with a missing control, absent evidence, untrusted time,
failure or inconclusive result as blocked. Keep the earlier failed run
when changing a candidate or investigating a test defect.

## Reproduce the software checks

Use an isolated Linux amd64 test machine. Install the Rust tools listed
in [security maintenance](security-maintenance.md), Git, GNU make, Python
3.11 or later, OpenSSL, iproute2, nftables and util-linux with working
subordinate user and group mappings. Run the namespace suites as an ordinary user. The directory
fixtures refuse host root. Run the paired platform's checks with its pinned Python
dependencies. Keep both source trees clean for a packaged run.

~~~sh
export LANRITH=../lanrith-rust
make check security
make integration LANRITH="$LANRITH"
make capacity LANRITH="$LANRITH"
make -C "$LANRITH" check-python
make catalogue
~~~

`make check` runs formatting, Clippy with warnings denied, unit and
integration test binaries, Python harness tests, deterministic mutations
and the maintenance provenance check. The mutation stream defaults to
65,536 cases. To reproduce a failure, use the printed decimal seed and
case count, for example `RPA_SEED=46202862 make fuzz RPA_CASES=65536`.
The separate interval property starts at 0x09cafe. Preserve the failing
seed, input, lockfile and compiler version.

`make integration` exercises the typed Netlink writer in fresh network
namespaces. The second run uses the paired compiler's actual object layout.
`make capacity` measures component work and kernel publication, including
the example maximum and overflow. It runs fourteen updates in each of
two fresh namespaces. The second run pins the test and a bounded competitor
to one logical CPU. Both runs include a maximum snapshot change, a
withdrawal down to one survivor after a 125 ms delay and a final empty
update. Preserve the wall duration of every update and the competitor's
CPU time. The numbers describe that host only. An unrelated packet loss or missed
withdrawal still fails the target workload.

## Test package installation and removal

Use a clean checkout, the paired platform and a private directory for
the rootless Podman image cache. After packaging, run the following
with the local release directory in `PACKAGES`. Only the preparation
step contacts a registry. It retrieves Lanrith's pinned Debian amd64
builder image.

~~~sh
export DEBIAN_CACHE="$NEW_PRIVATE_CACHE"
make lifecycle-prepare LANRITH="$LANRITH"
make lifecycle LANRITH="$LANRITH" PACKAGES="$PACKAGES" > "$NEW_RECEIPT"
~~~

The T08 lifecycle test checks the package set, source commit and payload
digests. It streams only the packages and two synthetic examples into a
fresh, network-disabled container with no checkout mounts. It checks the
seven commands and status alias, the inactive default and the absence of
an arm record. Reinstallation and purge must preserve the independent
configuration and disable marker. The receipt records the base, source,
manifest and test payload digests. Keep the signed image upgrade, boot
slot rollback and traffic tests separate.

## Boot the exact package payloads

The guest tests need qemu-system-x86_64, e2fsprogs and a reviewed Lanrith
Debian amd64 base archive with its independently verified SHA-256. The
directory guest also needs system-owned slapd, LDAP tools, schema files
and the dynamic loader on the host. Install the paired platform's compiler
dependencies, dpkg-deb and Cargo advisory tooling. Keep the base, private
lab caches, packages and evidence outside tracked source files.

~~~sh
export BASE="$REVIEWED_DEBIAN_ARCHIVE"
export BASE_SHA256="$REVIEWED_BASE_DIGEST"
export PACKAGES="$NEW_RELEASE_DIR"
export WORK="$NEW_TEST_DIRECTORY"
python3 packaging/release.py --version "$CANDIDATE_VERSION" --output "$PACKAGES"
make qualify LANRITH="$LANRITH" BASE="$BASE" BASE_SHA256="$BASE_SHA256" \
    PACKAGES="$PACKAGES" WORK="$WORK"
~~~

Lanrith verifies package records, dependency checksums, binary inventory,
alias, source revision and current advisories before extracting commands
into private temporary storage. The advisory check uses public package
metadata. The guests have no external network, shared host directory,
TAP device or physical device. Each starts from a fresh initramfs
containing the numbered test and synthetic owner inputs. Only `rollback`
uses a disk. Its three kernels share a 48 MiB ext4 volume backed by
an anonymous memory file. QEMU sleeps while the idle guest waits for
disk operations. The temporary volume disappears when the run ends.
An inert profile represents the previous installation. The signed prior
boot slot still requires a separate image trial.

Each unprivileged synthetic client connects from a separate process with
its assigned user and group. The controller and the concurrent owner
sampler keep their own credentials throughout. A worker failure blocks a passing receipt.
Failure summaries contain only a category and test source locations.

The kernel and fault guests sample the actual element timers with
independent, read-only libnftables contexts. They record the full interval
from immediately before to immediately after each read. The entire
inferred expiry interval must fit the original conservative bound. Busy
TCP and UDP tests keep an unrelated permission and its replies live
across that boundary.

The platform writes `$WORK/evidence/policy-qualification.json` plus the
input digest list, console and result for each suite. Keep all four kinds
of record. A full local pass means all selected package payloads passed
the mandatory guest list. The report explicitly leaves production and
release authentication unapproved. The test clock uses TCG instruction
counting. Only use this environment for functional evidence.

The `session_reuse` guest covers T04 with two IPv6 clients and a single
IPv4 camera behind NAT64. M has a static allow and H needs the camera's
grant. The guest retains M's original connection across the disabled
baseline, enforcement, the accounting conflict and recovery. It also
opens new connections, sends independent server data, and counts each
request and reply on both legs. Only the accounting changes at the
initial Stop and matching Start. The guest measures elapsed time from
before Stop until the first completed group of blocked H probes and
continues beyond W. Replays and a NAS restart must leave H blocked.
Another admission can reuse the NAS session ID once its exact address
ownership is verified. The new connection must survive late records
for its predecessor while the retired connection stays inert.

To repeat a targeted development case from a source build, use a new
directory and run `make vm SUITES="service installed rollback" WORK="$NEW_WORK"`
with the same exported platform and base inputs. For an exact package
subset use the paired script with repeated `--suite` arguments. A subset
retains partial status. Review the [paired workflow](../.github/workflows/paired-vm.yml)
before admitting any automated result.

Long runs can use separate fresh output directories and repeated
`--suite` selections. Keep a complete partition of the required suites.
To recheck those selections and a separate provider run, use the same
agent and Lanrith worktrees, base digest and packages.

~~~sh
python3 "$LANRITH/scripts/qualify/policy_agent.py" --agent . \
    --base "$BASE" --base-sha256 "$BASE_SHA256" --packages "$PACKAGES" \
    --combine "$WORK/admission" --combine "$WORK/services" \
    --combine "$WORK/paths" --combine "$WORK/lifecycle" \
    --combine "$WORK/providers" --output "$WORK/review"
~~~

Every submitted directory needs a finished report. A repeated suite,
missing guest, changed source, different package or advisory assessment,
or substituted evidence blocks the combined result. The reviewer checks
the measured build sources, harness and command digests independently
and verifies the copied records in the new directory. Retain failed and
interrupted experiments separately. Console evidence contains synthetic
packet measurements and is private. Command failures report a bounded
category or test location without copying the console into the error.

## Directory fixtures and remaining provider gates

The local provider suites need loopback-only namespaces, a temporary CA,
OpenSSL and local OpenLDAP and Samba AD tools. Samba also requires its
matching Python bindings. Authentik uses rootless Podman, a private
cache and the image manifests pinned in
[authentik_lab.py](../qualification/authentik_lab.py). Only the explicit
preparation command pulls these images. The server, worker, outpost, database and
Debian router share an isolated test network. Never reuse real credentials
or expose the internal fixture services.

~~~sh
export AUTHENTIK_CACHE="$PRIVATE_LAB_CACHE"
make authentik-prepare AUTHENTIK_CACHE="$AUTHENTIK_CACHE"
make qualify-providers LANRITH="$LANRITH" BASE="$BASE" \
    BASE_SHA256="$BASE_SHA256" PACKAGES="$PACKAGES" WORK="$WORK" \
    AUTHENTIK_CACHE="$AUTHENTIK_CACHE"
~~~

Keep `$WORK/providers` with the VM results. Provider-only runs have a
partial overall status and individual fixture results. For source-only
iteration use `make providers`, then `make samba` and `make authentik`
with the same base and cache variables. Both routed fixtures check the
baseline and 27 ordered edits. Address, accounting and clock observations
continue independently while the provider processes an edit. The tests
collect change, visibility, read and inspection times alongside new TCP
attempts and a second device's live UDP control. A completed edit is only a visibility bound for the local
fixture. Use an independent observation of provider visibility on a real
replicated installation.

OpenLDAP is a transport and error fixture. The Samba lab also runs the
Microsoft AD reader profile to check agreement on AD protocol records.
This supplies no evidence about a Windows server's ACLs, paging,
replication or ranges. Authentik outposts that omit the paging response
and AD servers that repeat a nonempty cookie cannot qualify those searches.
Record the rejected cases and the limits of complete unpaged reads.

On an isolated Microsoft AD installation provision a scoped reader,
a dedicated enrollment attribute, unique device keys, dual membership
links and the schema 3 group field. Use the shipped
[Microsoft mapping](../examples/ldap/microsoft_ad.json) with the actual
reviewed names. Confirm the source DC and highest committed USN. Follow
T03 on both encrypted transports with enough members to trigger range
continuation. Repeat the same edits and simultaneous packet tests, then
remove visibility, interrupt a page and switch to a stale replica after
a verified removal. Preserve each rejected attempt and the fresh complete
read required for recovery. A Microsoft AD release decision remains open
until those tests run on the intended server build.

## Procedure coverage

Use the suite names in the middle column to find the Python modules in
[qualification](../qualification). Rust tests are named by procedure where
they cover an acceptance case. A suite exercises only the listed behavior.
Follow the entire linked procedure on the signed candidate as well.

| Test | Local evidence | Checks that still need the target environment |
| --- | --- | --- |
| [T01](policy-agent-specification.md#t01-differential-forwarding) | `differential`, `oracle`, `kernel` and both routed provider experiments compare H, X, M, the spare, overlapping decisions, service misses, static takeover and withdrawal. | Repeat the disabled reference for each owner revision and topology. Capture every hop and a continuously permitted connection. |
| [T02](policy-agent-specification.md#t02-compiler-and-packet-properties) | Rust strict parsing, selector tests, interval properties and fuzzing. The differential guest checks both removal orders for overlapping TCP grants on IPv4 and IPv6. The independent reviewer checks established sockets and new attempts after reordering, duplication, withdrawal and unequal expiry. | Exercise the full generated range and direction matrix against the actual compiler and NICs. |
| [T03](policy-agent-specification.md#t03-directory-integration) | `directory` runs the reader with OpenLDAP. The three local provider fixtures cover encrypted transports and changes. Rust tests cover paging, attribute ranges and normalized identity. | Run the authorized Microsoft, Authentik and Samba services separately with actual scope ACLs, replication, paging and deletion. |
| [T04](policy-agent-specification.md#t04-accounting-and-binding) | Replay, occupancy, retirement, journal and ownership tests. `service`, `installed` and `access` observe credentials, Kea and session reuse. `session_reuse` keeps a static TCP transfer and new connections active through NAT64 during an accounting conflict. | Verify each actual NAS attachment and authenticated address. Include contention, roaming, privacy rotation, gaps, restart and the same NAT64 session-ID conflict. |
| [T05](policy-agent-specification.md#t05-time-concurrency-and-expiry) | Simulated clocks, commit fences, `faults`, `service` and routed edits bound eligibility, freezes, inspection and withdrawal. The kernel suite sends simultaneous UDP control and dynamic traffic across 64 consecutive bank switches. The kernel and fault suites measure busy TCP and UDP expiry under 2 s and 1.8 s guards. The final guard and a sibling permission remain live through the cutoff. | Instrument both directions at the final hop under the approved default and non-default loads. Include clock failure, suspend and resume. |
| [T06](policy-agent-specification.md#t06-protocol-behavior) | `protocols`, `transports` and `kernel` exercise TCP, UDP, ICMP, SCTP, portless packets, fragments, extension headers and idle retirement. | Repeat with each physical offload setting and include path MTU feedback before and after retirement. |
| [T07](policy-agent-specification.md#t07-real-translation-and-routing) | `translation`, `tunnel`, `owner_tunnel` cover NAT, changing prefixes, IPv6 ingress and actual TAYGA NAT64, NAT46 and chains. | Capture all legs of every configured path, aliases and protected endpoints. Verify real services and refusal points. Unknown mappings cannot count as supported. |
| [T08](policy-agent-specification.md#t08-fault-injection-and-lifecycle) | `owner`, `service`, `installed`, `faults` and `rollback` cover migration, installed systemd units, unsynchronized startup, failure, cold boots and emergency withdrawal. `make lifecycle` checks clean install, reinstall and purge. State tests exercise interrupted writes. | Exercise actual A/B images, real sleep lifecycle, power loss, filesystem limits, management availability and uninstall under traffic. |
| [T09](policy-agent-specification.md#t09-connection-ownership) | `retirement` uses the system conntrack interface to distinguish foreign, unmarked, differently zoned and independent traffic at the same IP. | Check each actual zone, translated tuple and owner transfer. Dynamic entries expire naturally. No broad deletion is available. |
| [T10](policy-agent-specification.md#t10-diagnostics-and-privileges) | `owner`, `service` and `installed` check offline review, shadow isolation, wrong UID, pagination, blocked consumers, interrupted delivery and observed residual flows. | Compare all operator answers to independent, time-aligned captures and canaries. Confirm permissions, redaction and resource limits on the installed image. |
| [T11](policy-agent-specification.md#t11-capacity-and-endurance) | `make capacity`, overflow and withdrawal tests. The service guest fills the diagnostic queue and removes a grant during a complete, oversized update. It verifies both the survivor and the refusal of new traffic. The retirement guest uses an otherwise identical three-connection ceiling to check refusal across families with ordinary traffic still live. The offline reviewer recomputes unrounded metrics and rejects incomplete data. | Run maxima and one-over under contention. Measure all six 30-minute halves, equal warm-ups and the full 24-hour soak on each minimum hardware profile. |
| [T12](policy-agent-specification.md#t12-local-radius-and-network-access) | `radius`, `radius_matrix` and `access` run generated FreeRADIUS, real test upstream and synthetic NAS clients. The matrix compares 14 scopes with 12 replies each, first stopped and then enforcing. Tests cover live VLAN loss, replacement and restoration. Tagged clients also test DHCP, renewal, DNS and NTP. | Execute all 25 rows with actual APs and switches, both reject choices, accounting, retry budgets, outage limits, independent access and delivered traffic. |

### Acceptance dependencies

The catalogue and the signed reviewer enforce the same procedure links.
Never tick an AC row based on one passing guest or a partial source fixture.

| Criterion | Required evidence | Criterion | Required evidence |
| --- | --- | --- | --- |
| AC01 | T01, T03 | AC11 | T05, T07, T08 |
| AC02 | T01, T02, T07 | AC12 | T09 |
| AC03 | T01, T08, T09, T11 | AC13 | T08, T10 |
| AC04 | T03, T05 | AC14 | T03, T04, T10, T11 |
| AC05 | T04, T05, T12 | AC15 | T08, T09 |
| AC06 | T01, T02, T06, T07 | AC16 | T12 |
| AC07 | T02, T06 | AC17 | T01, T12 |
| AC08 | T02, T07 | AC18 | T12 |
| AC09 | T06, T07 | AC19 | T11 |
| AC10 | T03, T05, T08, T11 | | |

### Regression index

| Change | Required observation |
| --- | --- |
| #50 | T09 preserves all independent connection IDs at the same address. T04 consumes the valid event after a skewed event. |
| #49 | T04 requires an exact host claim even with a current delegated prefix. T07 distinguishes missing, stale and explicitly offline WAN evidence. |
| #48 | T05 accepts the bounded one-second lead without extending the evidence lifetime. |
| #47 and #29 | T08 keeps ordinary forwarding available while installed workers and the supervised translator wait for trustworthy time. |
| #41 | T11 measures the slow small receipt and maximum payload independently, then repeats overload under CPU contention. |
| #37 and #36 | T03 and T04 check real schema behavior, search modes, verified removal, lease scope and restart checkpoints. |
| #18 | T07 and T08 check the immutable owner fingerprint, generation changes and identity on both sides of translation. |
| #7 | T07 uses new tuples normally, then deliberately retains an ICMP identifier and mark in an isolated run. |
| #5 | T07 proves the pool return route and the receiving endpoint before accepting any negative result. |

## Physical release decision

Follow [the signed evidence procedure](physical-evidence.md) only after
a successful VM stage. Bind the previous and candidate images, exact source
and package hashes, workload, captures and environmental inventory to the
same trial. Reject any pair below 98 percent baseline throughput or above
1 ms added p99 forwarding latency. Any unaccounted loss, reset, missed
deadline, unauthorized delivery or missing observation blocks release.
Published component provenance, measured image compatibility and human
approval of the migration remain separate requirements.
