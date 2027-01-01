# Operating the schema 3 policy agent

Installations start disabled. Review admission and forwarding changes
separately and test them on isolated equipment before deploying a signed
image. Keep an independent recovery path to the previous image.

## Who can do what

Lanrith compiles the scope choices, ordered firewall, fixed interfaces,
directory identity, static translations, system accounts, service files and
profile. The reader has a read-only directory bind. The collector reads
accounting and sampled network observations. A separate reconciliation
process owns decisions and history. The helper has CAP_NET_ADMIN and writes
elements in reserved objects through typed Netlink requests. It cannot
accept arbitrary object names, commands or rules from clients.

| Path | Producer and readers |
| --- | --- |
| /etc/router-policy-agent/agent-v1.json | Owner configuration for agent roles. A missing file selects disabled. A malformed or unreadable file is an error. |
| /etc/router-policy-agent/reader-v1.json | Root-owned provider mapping for the reader. Bind secrets are separate. |
| /etc/router-policy-agent/profile-v1.json | Offline owner profile read by the helper and recovery tool. |
| /etc/nftables.conf and /usr/share/lanrith/policy-v3.nft | Owner rules and the signed extension. Live inspection checks the normalized immutable program as well as the input digests. |
| /run/credentials/router-policy-reader.service | systemd provides ca.pem and bind-password only to the reader. |
| /run/lanrith-radius | FreeRADIUS service origin, two pinned accounting segments, receipt progress, readiness flags and private wired cache. |
| /run/router-policy-leases/current | The Kea observer publishes complete, stable lease observations by subnet. |
| /run/lanrith-policy | The owner publishes clock.json, facts.json and routes.json. Separate groups restrict evidence and route reads. |
| /var/lib/router-policy-v3 | Persistent root-controlled arm and withdrawal receipt, separate private history and writer directories. Preserve this volume across image changes. |

The local LRP1 protocol uses bounded JSON frames and Unix peer credentials.
Separate sockets carry directory snapshots, retry progress, collections,
continuity checks, writer operations and status. The collector authenticates
the service origin and journal files. The helper can inspect the receipt
position without access to the accounting segments. The optional remote
accounting adapter is outside this release.

A proposal includes the authenticated accounting epoch and receipt position.
The helper checks the journal head before staging, immediately before the swap
and after activation. The collector can confirm that an intervening suffix
contains only same-session progress or admissions that changed no established
binding. A new Start, replacement, dispute, Stop or uncertain suffix needs a
new computation. Crossing an unchanged suffix cannot move a proposal's
original observation or extend its deadline.

A locked progress file can indicate a receipt being appended. Only lock
contention permits a retry. Each attempt reopens the file, authenticates
the origin and checks the latest position. Both sides share a retry window
of at most 25 ms within the original 100 ms proof budget. The earlier
route or proposal guard can shorten both limits. A changed suffix, an
inconsistent counter or an unavailable authority cannot confirm continuity.

A complete directory frame carries both start and completion on the wall
and suspend-aware clocks. The health fields directory_started_ms and
directory_completed_ms report these observed UTC times. last_directory_ms
is the conservative start after subtracting the qualified replication lag.
Use that earlier observation for expiry, completion for the W withdrawal
budget, and inspection_ms for the verified kernel readback.

## Configure the paired platform

Start with the actual owner declaration on the paired Lanrith branch.
The synthetic declaration in tests/support/policy/additive.py and the
scope variants in tests/support/radius/declarations.py illustrate the fields.
Credentials in the guest tests are generated for disposable fixtures only.

1. Configure identity.radius with individually authenticated NAS clients,
   separate upstream credentials and identity.radius.admission.scopes.
   Use one exact selector per wired port or SSID when policies differ.
   Default placement is dynamic, the default rejection action is reject and
   wired outage caching defaults off. A fixed expectation compares and
   strips an upstream VLAN. It supplies no proof of actual placement.
2. Review the ordinary network policy for every scope. A verified upstream
   rejection can lead to local admission only with explicit accept_local.
   That exception also covers disabled accounts. Dynamic local acceptance
   requires an explicit NAS default or a selected approved network. Invalid
   placement and challenges never use this exception. Neither local nor
   cached sessions can contribute grants. They can still be the peer of
   another device's independent grant.
3. Verify Class echo and exact Acct-Session-Id correlation through Start,
   advancing Interim-Update and Stop. Record NAS restart events and configure
   the actual interim interval on each NAS. The current local adapter expects
   a Class token of 48 lowercase hexadecimal characters. Its first 16
   characters identify the issuance cursor. Never copy a live token into
   a status request or an issue. Qualify source protection on the access
   layer because MAC identities can be cloned.
4. Select identity.additive.mode shadow, a stable issuer, a nonzero topology
   generation and one directory authority. Configure credential references,
   CA, IP, TLS name, provider, bases, scopes, object classes, enrollment
   and mapped attributes. Use stable IDs and direct membership. Test the
   chosen schema against its real provider before relying on it.
5. Set the NAS interval and measurement bounds together. Defaults are a
   30 second directory interval, 60 second accounting interval, 90 second
   evidence lifetime and 2 second withdrawal budget. These are upper
   bounds. The earliest applicable expiry, session limit, address lifetime,
   path validity and clock margin restrict every contribution. A stopped
   process cannot renew the pre-armed kernel guard. Include all three
   timer margins in the refresh budget. The default 50 ms margin reserves
   50 ms at lease calculation and another 100 ms when staging elements.
   A contributor with no time left to stage cannot prevent independent
   grants from renewing.

6. Check connection capacity before admitting the image. The example
   owner uses one limit of 8,192 new dynamic connections across both
   banks and families. The writer requires a tracking capacity of at
   least 16,384 so at least 8,192 slots remain outside that limit.
   Budget for existing ordinary demand, transient allocations and any
   extra translation legs in the model measurements. A higher ordinary
   reserve can be required by a particular workload. Keep enforcement
   off if the measurements do not substantiate it.

### Directory policy format

Each direct group has one UTF-8 JSON document with `schema_version` set
to `3` and a `rules` array. An empty array withdraws the group. A bad
rule, duplicate key or unknown field invalidates the whole group. The
maximum is 16 KiB per document and 64 rules per group.

| Rule field | Meaning |
| --- | --- |
| `id` | Unique within the group. Use 1–64 ASCII letters, digits, dots, underscores or hyphens. |
| `direction` | `to_device` allows the peer to initiate. `from_device` allows the device to initiate. |
| `peer` | Select exactly one `host`, canonical `cidr`, named `network` or `internet` set to true. A missing network deactivates only the affected rule. |
| `protocol` | One of `tcp`, `udp`, `icmp`, `icmpv6` or explicit `all`. |
| `ports` | Required only for TCP and UDP. Supply destination ports from 1 to 65535 or inclusive ranges with `from` and `to`. |
| `types` | Required only for ICMP or ICMPv6. Supply integer types from 0 to 255. |
| `reason` | A human description of 1–256 printable characters. It has no effect on matching. |
| `expires_at` | Optional UTC deadline in `YYYY-MM-DDTHH:MM:SSZ` form. Earlier evidence deadlines still apply. |

The [camera example](../examples/v3/camera.json) shows separate directions,
port ranges and a fixed expiry. The [maintenance example](../examples/v3/maintenance.json)
matches any eligible protocol for one host. Check warnings for Internet
ingress, zero prefixes and all-protocol rules before approving a group.
Either endpoint can supply a matching permission. Removal of one contribution
leaves independently authorized flows intact.

### Directory credentials

The reader opens the credential files on each attempt. Restart the reader
unit after rotating its systemd credential sources so it receives a new
credential directory. A failed bind or TLS check cannot fall back to
plaintext. The offline provider check performs no network I/O. For an
approved test directory the following read-only integration check performs
a real bind and complete read without submitting a policy update.

~~~sh
router-policy-reader check "$READER_MAP" --ca "$CA_FILE" --password-file "$PRIVATE_PASSWORD_FILE"
~~~

### Qualify a directory

The reader reports a normalized content digest, a configuration fingerprint
in `authority`, counts of enrolled and active devices, policy groups and
direct device memberships. An AD check also reports the source revision.
A successful search with zero enrolled devices does not demonstrate a
working mapping. Compare the counts against a known inventory, then prove
that a rename retains the stable IDs and that a deleted membership disappears.
Changing a page size, base or server requires a new owner profile.
Credential rotation leaves the authority unchanged.

* [Authentik](../examples/ldap/authentik.json) uses the LDAP outpost's
  `user` and `group` classes, `uid`, `ak-active` and site-defined enrollment,
  MAC and group policy attributes. The read identity must be allowed to bind
  and search the full configured subtree. Check the
  [provider permissions](https://docs.goauthentik.io/add-secure-apps/providers/ldap/).
  The pinned 2026.11.1 outpost returned complete unpaged results in the
  test domain. It omitted the requested paging controls. Use page size zero
  on that profile and qualify its unpaged limits with the real inventory.
* [Samba AD](../examples/ldap/samba_ad.json) and
  [Microsoft AD](../examples/ldap/microsoft_ad.json) read binary objectGUID,
  userAccountControl and both membership directions. Map the site attributes
  to fields present in the deployed schema. The disposable Samba example
  uses employeeType, telephoneNumber and group description. Reserve these
  fields exclusively in the lab. For a deployment require administrator-only
  writes to every policy, enrollment and identity field. Use a single verified domain
  controller and requalify replica changes. In the Samba 4.25.3 test domain,
  three records with a page size of one caused a repeated continuation cookie.
  The reader rejects that attempt. Select a qualified page size or a complete
  unpaged search. Never accept a partial last page or a missing range.

## Supply independent evidence

The generated service accepts a valid upstream admission independently of
the agent. A lost receipt empties the journal readiness flag. Ordinary
replies continue. Both the helper and collector refuse further authorization
from that epoch. Restore the local writer and restart FreeRADIUS under the
owner's change procedure. A new root-created epoch, fresh login, accounting
and ownership are then required. Removing a readiness file or editing it by
hand is unsafe. The cache has its own loss flag. A stalled cache cannot
preserve a hit after an unrecorded rejection.

The local adapter tracks up to 4,096 live sessions with an additional
bounded reserve for pending admissions and conflicts. An excess session
cannot contribute even if another session ends later. It still counts as
a possible conflicting claimant. If all 8,192 positions are occupied and
a new admission cannot be tracked, `nas_resync_required` suspends grants.
Restore a verified accounting epoch for each affected NAS, then obtain
fresh admissions, Starts and ownership. No counter reset or manual journal
edit can establish that continuity.

* The fixed-port cache requires an independent root-owned regular file
  /run/lanrith-radius-ports.json. Index by scope name. Each value contains
  network, incarnation and valid_until_ms measured with CLOCK_BOOTTIME.
  Refresh it from the actual switch configuration. Change the incarnation
  on every placement change, including a change followed by a reversal.
  Verify the same network and incarnation at acceptance and again at reply.
  A wired dynamic hit can only return its previous explicitly assigned VLAN.
  Reuse ends at the earlier of 300 seconds and the upstream session limit.
* For DHCP, keep the signed subnet-to-network mapping and dedicated Kea
  observer. An IPv6 neighbour can corroborate an exact authenticated report
  after the session started. A delegated prefix or an NDP entry alone supplies
  no identity. A disputed or reassigned address loses its old episode.
* If a NAS omits placement, a separately trusted owner adapter can publish
  /run/lanrith-nas/ownership.json as a private root-owned file. Schema 1
  includes the current kernel boot ID in boot, plus assignments and addresses.
  See [Assignment and Address](../crates/evidence/src/binding/sample.rs).
  Bind assignments to the exact NAS, attachment, session, admission and MAC.
  External address rows require kind static or enforced, a generation,
  original observation time and finite validity. Use a new generation on
  reassignment. Publish atomically and withdraw stale attestations.
* The local clock sampler requires current, synchronized chrony evidence.
  It rejects local fallback and excess uncertainty. The helper also checks
  the route, delegation, translator generation and interface indices.
  Unknown mappings and unsupported paths cannot inherit another path's grant.
* The operator may atomically publish independent control measurements in
  /run/lanrith-policy/canaries.json. Schema 1 requires boot, owner_revision,
  start_ms, end_ms, sent, delivered and replied. Sample with CLOCK_BOOTTIME.
  The interval and age must each be at most five seconds. Missing or invalid
  evidence is unknown. The status client never generates probes.

## Review the migration offline

Use the Lanrith checkout to generate a private template. These commands
require no access to a router. Use new paths on a private filesystem.

~~~sh
umask 077
python3 scripts/qualify/policy_preview.py --router "$SHADOW_OWNER" --output "$PLAN"
~~~

The compiler fills config, admission, the effective ordered access rules
and configured services. Fill the null observations from the prior image,
the shadow run and independently measured owner verdicts. Provide the
previous signed image digest, every legacy placement and delegation, ignored
groups and implicit restrictions. For each scope record prior behavior and
whether the NAS supplies its selector, fixed-port proof and rejection detail.
An empty inventory list is an explicit statement of absence. Retain the
before-and-after review privately.

Supply UTC and boot milliseconds, the verified directory start, normalized
records, correlated bindings and named cases. A case includes a flow,
previously_allowed, path_verified, ordered independent decisions and the
translation list. Include one decision per representation. Supported
decisions are allow, deny, reject, protected and unmatched. Include failed
paths, absent grants, broad rules and static exceptions in the review.
Use the generated synthetic review.json from make fixtures as a format
example. Never use synthetic evidence to approve a deployment.

~~~sh
router-policy-check preview "$PLAN" > "$PRIVATE_REVIEW"
~~~

Inspect newly_reachable, risks, missing_selectors, unsupported_paths,
admission_after and the cases. The comparison covers supplied cases.
Configured listeners and static policy still need independent packet
measurements. Resolve mismatches before approving. Enforce requires the
exact plan in identity.additive.migration.preview and explicit previous_image,
approved_owner_revision and preview_sha256. The compiler checks the
projection against current owner intent. The finalizer reruns the checker
and verifies the owner profile in a separate network namespace, then removes
the private plan from the image. Never rewrite the legacy policy automatically.

## Start the isolated lab image

Run the ordinary network, admission and router service controls before
turning on the agent. Repeat them throughout the test. Keep a separate
management path to the guest.

* Disabled has no readers and no writer. An absent configuration reports
  disabled with an unverified installation. Absence alone cannot prove a
  successful transition from enforce.
* Shadow runs the reader, collector, reconciler and facts sampler. Its
  runtime state is ephemeral. No extension or helper starts. The owner
  compiles the proposed enforce firewall separately for offline verification.
  The forwarded baseline stays in effect. Check predicted changes against
  measured service and packet outcomes for this exact owner revision.
* Enforce installs the reserved empty extension. The helper requires the
  current owner's arm record. The reader publishes a volatile LRD1 record
  in /run/router-policy-reader/verified before sending each complete
  snapshot. This lets the helper reject old proposals during a stalled
  delivery. Only the immediately prior observation of identical contents
  can complete on its original deadline. A malformed record cannot renew
  an installation. A single reader owns the publisher lock. The helper
  briefly shares a lock on the reader directory around the swap and final
  evidence checks. A reader with changed evidence closes admission to
  another swap first. Both lock attempts share the earliest of the
  original read deadline, 100 ms after completion and one eighth of W
  after completion. If the helper freezes, the reader still replaces
  the receipt. The kernel guard remains on its original cutoff.

The reconciler can skip a redundant publication early in a verified
window. The journal, topology, issues, contributions and rule revisions
must agree, with no replacements. The installed deadlines stay in force
even when observations would allow a longer lifetime. A shorter UTC or
elapsed deadline, a changed permission or a new directory read always
triggers reconciliation. This optimization cannot extend the guard.

An exact TCP or UDP service can share a classification of a complete
routed peer prefix. A classification alone cannot authorize a packet.
Both links, direction, device, protocol and service remain part of each
permission key. The recheck also requires the flow token. A partial
range or a translation handoff uses the interval maps. Permission
lifetimes remain independent even for devices sharing a prefix. The
writer can defer an optional extension on the inactive bank only if
the existing element covers the next guard and the reserve period,
and still expires within the new deadline. It never defers a removal
or an earlier cutoff. Both staged and active contents undergo readback.

The owner enables router-policy-start.timer separately from network boot.
The service manager creates runtime directories. For the first enforce
boot only, use the following sequence on **new, empty lab state** as root.
The sysusers and tmpfiles configuration must already have run. Use the
independently reviewed 64-digit digest for OWNER_REVISION. A writer epoch
of 1 is for an entirely new installation.

~~~sh
systemctl stop router-policy-start.timer router-policy-start.target
systemctl stop router-policy-reader.service router-policy-collector.service router-policy-reconcile.service router-policy-helper.service
systemctl start router-policy-extension.service
router-policy-recover verify
setpriv --reuid=router-policy-helper --regid=router-policy-ipc --init-groups /usr/bin/router-policy-helper initialize
setpriv --reuid=router-policy-reconcile --regid=router-policy-ipc --init-groups /usr/bin/router-policy-collector initialize --epoch 1
router-policy-recover arm --owner-revision "$OWNER_REVISION"
systemctl start router-policy-start.target router-policy-start.timer
router-policy-status health
~~~

Stop at any error. Check the JSON from verify for empty and armed false
before initialization. Start the target only after successful arming.
If state already exists, preserve it. Never use initialize to fix a failed
start. Check the owner, image, receipt epoch, filesystem and history first.
An interrupted durable update can complete on restart only if its generation,
contents and recorded floor agree. Corruption and rollback require trusted
recovery or a controlled new installation with fresh epochs.

No positive authorization is recovered from storage. Expect the initial
wait for time and fresh evidence. A device requires another eligible
session observation and address proof after a restart. TUN access requires
a proven live owner mapping, path, interface and return route on both
sides. A translator pool address without an exact mapping contributes no
permission. Unsupported dynamic pools remain outside enforcement.

## Diagnose decisions

Use a local root session for detailed status. Restrict the output and the
input files to the authorized operators. These commands never submit a
firewall proposal.

~~~sh
router-policy-status health
router-policy-status admissions
router-policy-status grants
router-policy-status audit
router-policy-status compare "$CASES"
router-policy-status explain "$ONE_CASE"
~~~

* Check state, reason, observation ages, synchronization, retry and last
  invalidation. A healthy result with zero contributions is possible.
  A waiting or degraded worker can coexist with ordinary network access.
  A slow publication or withdrawal explicitly reports pending and
  unverified. The CLI retries a pending detail request within the same
  750 ms budget and preserves the cursor. Retry the command if it still
  reports writer_pending. The separate diagnostic listener requests an
  eight-connection backlog and keeps one pending query in memory. If it
  is busy, allow older requests to drain before retrying. Investigate
  unresolved outcomes immediately. Measure packet delivery separately.
* Compare desired, submitted, acknowledged and inspected revisions.
  Inspect the remaining lease independently of evidence expiry. Check
  canaries, orphaned flows, update and withdrawal durations, resource use,
  queue depth and failure counts. When observations are unknown, repeat
  independent control probes and inspect the actual ruleset. Do not treat
  a missing value as zero. A failed ledger inspection can report
  `flow_ledger_error` with a reason code, including `writer_generation`
  when publication overlaps the observation. Keep normal logs limited
  to reason codes and counts.
* The helper reports failure categories without file contents or endpoint
  identities. For `writer_route_record`, check publication and ownership
  of the route observation. For `writer_route_clock` or `writer_route_age`,
  check both timestamps and the sampler. For `writer_route_layout` or
  `writer_link`, recheck the topology and interface identities. For
  `writer_layout` or `writer_program`, verify the owner profile and the
  installed rules. For `writer_tracking_capacity`, verify that the helper
  can read the system connection limit.
* Check `connection_tracking` for a current aggregate count, capacity,
  free slots, dynamic ceiling and reserve. A supported capacity means
  the configured limit fits. It makes no claim about workload headroom,
  current permission matches or the ownership of individual records.
  The ledger and the system tracking table have different lifetimes.
* Use admissions to distinguish upstream, local, cached and rejected
  requests, expected and verified attachment, and eligibility. Use grants
  for each surviving rule and episode. Check the recent audit for errors.
  Pages have at most 32 rows. Supply the returned next value unchanged as
  --cursor on the same command, with the same comparison input if applicable.
  Restart from the first page on stale_revision. Recent audit and admission
  histories retain up to 256 rows. Check truncation and omitted counts.
* The comparison file has schema 1, owner_revision and an array named cases
  with 1 to 256 uniquely named preview cases. The explanation file is one
  such case. The static decisions, translation path and prior access in
  these files are operator inputs. Verify the predicted endpoints, ports,
  contributors and deadlines by probing from the real representations in
  the lab. A policy match, a verified installation and a delivered packet
  are separate observations.

## Emergency withdrawal, return to service and rollback

On a running enforce image, run these local commands as root even if the
reader, upstream or helper is down. Leave the ordinary firewall, admission,
DHCP and routing services running.

~~~sh
router-policy-recover disable
router-policy-recover verify
router-policy-status health
~~~

Disable invalidates the persistent arm and attempts independent withdrawal
of the reserved generation guards. Verify inspects the actual program and
guards. Require both commands to succeed, armed false, an empty observation,
failed probes for agent-only traffic and successful ordinary control probes.
A failed disable is unverified even if a guard times out. If the owner
program has drifted, preserve the failure evidence and restore the reviewed
owner image while disarmed. Never flush the ruleset, clear a conntrack zone
or delete by address. Retired flow state is left inert to expire.

The withdrawal receipt is valid for the observed boot and owner revision
only. Recheck after a restart. Before leaving enforce, first disable and
verify on the original image, stop the timer and policy workers, verify
again and retain the results. Use the owner image procedure to select
shadow, disabled or the approved prior image. Remove the extension and
packages through the owner build. Preserve ownership history, writer
serials, the persistent interlock and ordinary network settings. Repeat
the packet and admission controls. If recovery cannot establish an empty
installation, report the transition as unverified.

The rollback image must match the approved prior release digest and
declare a compatible shared state contract. Stage a compatible inert
image before the first enforce upgrade from an older system. Do not
restore an earlier copy of the shared state volume or a legacy reader
that can ignore the interlock. Rollback of admission configuration is
a separate owner decision.

For an approved return to service, stop the policy workers as above,
keep the extension installed, verify empty, explicitly arm the reviewed
owner revision and start the target and timer. Skip both initialization
commands. Arming permits a fresh evaluation only. Check new login and
ownership evidence, a fresh directory snapshot and independent delivery.
The sleep hook also disarms enforcement, so repeat this recovery procedure
after suspend.
