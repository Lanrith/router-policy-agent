> **Historical Go documentation.** For the Rust implementation, start with the [current guide](../README.md) and [operator procedures](operations.md).

# Directory collection and RADIUS evidence

The selected LDAP directory supplies active identities,
original groups and group policy. RADIUS supplies the agent's network-session
evidence. Neither source can grant control over the router-owned protected
floor, and a directory read cannot establish network ownership.

## Directory collection

`internal/directory` provides the read-only collector used by the Linux reader
command. It does not install a service. `New` accepts private connection
configuration and a cancellable credential callback. `Collect` opens a new
connection and obtains credentials
again on each call; it caches neither credentials nor directory entries.
Concurrent calls use separate connections. A shared credential callback must
itself be safe for concurrent use and honor its context.

Use an explicit `ldaps://host:port` or `ldap+starttls://host:port` endpoint.
The reader verifies the certificate chain and hostname against system roots or
a cloned deployment CA pool and requires TLS 1.2 or later before binding. Connection, bind and
all searches share a deadline of at most ten seconds. Cancellation closes the
socket and joins LDAP cleanup. Errors expose a fixed collection failure and,
where applicable, cancellation, not server diagnostics or private endpoints.

A deployment may explicitly set `PlaintextUntil` for a temporary LDAP test.
This accepts only `ldap://` with a private or loopback literal IP, no IPv6 zone
or mapped address, no custom CA, and an expiry within 24 hours of startup.
It is not selected after a TLS failure. Expiry is checked before credentials,
caps the connection deadline, and is checked again before returning a snapshot.
Credentials and directory data are unencrypted on this path. Expiry stops new
collection; previously accepted grants keep their normal, independently bounded
lease deadlines. This exception does not qualify production TLS or source authority.

By default the reader searches one level under the account and group bases. With no
`mapping`, it uses Authentik's `ou=users` and `ou=groups` under `base_dn`,
the `uid` and `cn` identity fields, `ak-active`, `member`, `memberOf` and the
original group's `network_policy_v1`. The default mapping accepts LDAP BOOLEAN
`TRUE` and `FALSE` and their historical lower-case spellings. The default bind identity is an immediate
child of `ou=users`. [Authentik LDAP provider](https://docs.goauthentik.io/add-secure-apps/providers/ldap/)

The optional `search_mode` in `reader.json` controls both searches.

- `auto` (default) requests an ordinary bounded search. If the server reports
  `sizeLimitExceeded` within the client's capacity, the reader discards both
  result sets and restarts both searches with critical paging.
- `unpaged` requires a successful ordinary completion for each search. Select
  it for a provider with complete ordinary searches and no paging support.
- `paged` requires the RFC 2696 response control on every page and an empty
  final cookie. Select it to skip the ordinary attempt on a large directory
  with a smaller server limit. A missing, invalid or repeated continuation
  rejects the entire read.

All modes reject referrals, truncation, excess entries, timeouts, and
connections closed before the final result. The original deadline and byte
budget cover any retry. [LDAP search](https://www.rfc-editor.org/rfc/rfc4511#section-4.5) · [Paged search](https://www.rfc-editor.org/rfc/rfc2696)

To use another schema, supply the complete `mapping` object. For example, this
configuration reads groups from `groupOfNames` and accounts from `inetOrgPerson`
with a MAC attribute available through an auxiliary class. The directory
administrator must reserve the selected attributes and restrict writes to
policy administrators. In particular, a self-editable `description` or
`employeeType` cannot be an authority for network access.

```json
{
  "users_base_dn": "ou=People,dc=example,dc=test",
  "groups_base_dn": "ou=Roles,dc=example,dc=test",
  "user_object_class": "inetOrgPerson",
  "group_object_class": "groupOfNames",
  "user_id": "entryUUID",
  "group_id": "entryUUID",
  "user_rdn": "uid",
  "group_rdn": "cn",
  "device_mac": "macAddress",
  "group_name": "cn",
  "device_active": "employeeType",
  "active_value": "enabled",
  "inactive_value": "disabled",
  "group_member": "member",
  "group_policy": "description"
}
```

Base and member DNs in explicit mappings retain attribute value case. Each
entry has one naming attribute/value in its RDN. With `mapping`, both search
bases lie at or below `base_dn`, and the lookup identity may be in a separate
service-account container below that base. The reader requests the configured
object class within each base. The bases can coincide when the two classes are
distinct and their matching entries are disjoint.

Set `user_scope` or `group_scope` to `subtree` for nested containers. The
default for each is `one`. A subtree includes the base object itself when its
class, naming attribute and mapped fields match. The reader checks that every
returned entry lies within the configured base. Referrals and partial member
attribute ranges invalidate the read.

For binary identities such as Active Directory's `objectGUID`, select the
attribute in `user_id` or `group_id` and set its associated `user_id_encoding`
or `group_id_encoding` to `hex`. The stable policy ID is lowercase hex of
the 1–64 bytes in LDAP wire order. Text is the default. Treat changing a live
identity attribute or encoding as an identity migration. [Microsoft objectGUID](https://learn.microsoft.com/en-us/windows/win32/adschema/a-objectguid)

An integer account-control field can use `disabled_bit` in place of both
text values. For example, `device_active: userAccountControl` with
`disabled_bit: 2` accepts a canonical unsigned 32-bit decimal and marks
the account active when bit 2 is clear. Missing or malformed data invalidates
the collection. This rule tests one flag. Sites that also use lockout,
expiration or other eligibility rules need an authoritative status attribute
that represents those rules. [Microsoft account-control flags](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

- Use directory-managed, unique textual IDs, such as `entryUUID`, which remain
  stable across renames. A MAC can appear on only one device. Groups grant
  policy solely through their own policy attribute. Duplicate or multi-valued
  identity, activation or policy fields reject collection.
- A missing dedicated MAC attribute identifies a non-device account. A
  supplied dedicated MAC must parse as an Ethernet address. If the MAC field
  is also the account ID or naming field, ordinary human names are skipped.
  A device needs one value for its configured activation rule. An unknown or
  absent value invalidates the read.
- A group's `group_member` contains direct member DNs. Each member must resolve
  inside the searches. Omit `member_of` when the directory makes the group
  authoritative. Set it to a backlink attribute, such as `memberOf`, to check
  direct edges in both directions. Nested groups never give a device their
  parent policy. The default Authentik mapping recognizes the separate
  per-user virtual group.

- Malformed group-policy JSON is retained for the compiler's device denial;
  it is not silently discarded to authorize from the remaining groups. Names
  beginning `vlan-`, `trusted-`, `guest-`, `untrusted-`, `infrastructure-`,
  `security-` or `assessment-` mark a group as network-related when its
  attribute is missing. These case-sensitive reserved prefixes grant nothing;
  policy still uses stable group IDs.

Configuration caps groups at 8,192, accounts at 4,096 and page size at 256.
The account quota counts non-device accounts too. BER responses are limited
to 2 MiB per message and 32 MiB per connection, with local depth/node limits
checked before the dependency parses them, including BER embedded in paging
controls. Limits also cap aggregate nodes across the connection. Unsupported
controls reject collection. Entry attribute data is limited to
1 MiB, each attribute value to 16 KiB, and the typed snapshot to 16 MiB.
Exceeding a limit returns no snapshot rather than a permitted subset.

`ObservedAt` is sampled before credential retrieval and dialing, so the time
spent collecting consumes authorization lifetime. Concurrent directory updates
can occur between the group and account searches. Checking both membership
directions catches inconsistent edges.

### Qualification before integration

The loopback tests prove the client behavior, not the installed provider's
authority or freshness. Before connecting this library to enforcement:

1. Verify the existing scoped identity can read the complete intended account
   and original-group namespace without directory administration privileges.
   A restricted partial view cannot be accepted as a complete policy source.
2. Verify the provider uses fresh direct searches. A stale outpost cache read
   cannot be stamped as a new authorization observation.
3. Independently review effective group/user attribute-write permissions.
   Authentik permits custom attributes to overwrite built-in LDAP attributes;
   client-side shape checks cannot prove that a well-formed `uid`, active flag
   or membership came from an authoritative field. Reserved identity/status/
   membership overrides must be excluded upstream. Verify nested-group and
   virtual-group behavior against the direct-membership contract.
4. Test account disablement, group/rule removal, absent policy, certificate and
   credential rotation, partial reads and outages through the final runtime.
   Collection failure must not refresh an old permit.

Provider configuration, credentials, CA material and these operational records
remain private. This library does not change provider settings or permissions.

### Qualify a provider build

In an isolated copy of the selected provider, record its running artifact digest,
search mode and reader/helper binary digests. Keep its intended ACLs and attribute
mappings. Use a synthetic base with two original groups (placement and access),
an active MAC account and a second account. Give the MAC both direct memberships
and valid ownership evidence for exactly one test grant. Run each command as the
non-root reader with its polling process paused and the disposable enforcing
helper available. Each successful check submits a fresh snapshot to that helper.

```sh
router-policy-reader -config-directory /run/router-policy-reader -check-provider single-page
router-policy-reader -config-directory /run/router-policy-reader -check-provider multi-page
```

For a provider using ordinary searches, run `-check-provider unpaged` with
the same synthetic grant, remove its direct membership, then run
`-check-provider unpaged-withdrawn`. Interrupt an ordinary search after it has
sent entries and verify that the previous grant deadline does not advance.
Each ordinary check requires two visible accounts and two visible groups, an
active device with a direct membership, verified TLS and a fresh helper
receipt with the expected positive or zero grant count.

The first command requests the normal 256 entries per page and requires one
populated page for each OU. The second requests one entry per page and requires
at least two populated pages in each OU. Both require terminal paging controls
and an applied receipt with a positive grant count. Confirm the expected grant
in the disposable firewall and verify its original expiry. Interrupt an account
continuation after the group search succeeds and rerun the second command. It
must fail with `collection_failed`, with the same previously applied deadline.
Restore paging and remove the MAC's access-group membership on both directory
edges while retaining its placement and current ownership evidence. Check the withdrawal with the final command.

```sh
router-policy-reader -config-directory /run/router-policy-reader -check-provider withdrawn
```

Require exit zero, an applied zero-grant receipt and removal of the synthetic
grant from the firewall. Keep the exit status, bounded JSON result and the
tested digests and mode together. Check each change to the provider build,
search mode, visible schema or policy-reader version in the same way. The
single-stage command reports an unexpected grant count as failure even when
the helper successfully applied that collection.

## Reader command

For an offline build check, pipe the generated `reader.json` into the reader
binary that will run on the router. Supply the optional lookup DN to check its
scope against `base_dn` and the selected mapping.

```sh
router-policy-reader -check-config -check-bind-dn "$bind_dn" < reader.json
```

A successful check prints `{"result":"pass"}`. Invalid configuration exits
with status 1. The check uses the production parser and transport and mapping
rules. Credential loading, CA verification and directory and helper connections
happen separately at runtime.

Build `cmd/router-policy-reader` with `make build`, then run it under the
separately provisioned non-root reader identity:

```sh
router-policy-reader -config-directory /run/router-policy-agent-reader
```

This command requires a separately installed helper. It does not create a socket,
start a helper, reset state or install firewall rules. The helper, not the reader,
selects shadow/enforce mode and obtains bindings and protected configuration.
Deployment and source qualification are still required before enabling grants.

The private directory must belong to the reader UID, have no group/other access,
and have trusted non-writable ancestors. The process refuses root or differing
real/effective UIDs. Files must be single-link regular files owned by the same
reader UID with mode `0400` or `0600`; symlinks, special files and executable or
shared-readable files are rejected. A deployment supervisor must provision this
directory rather than granting the process access to privileged configuration.

`reader.json` accepts exactly these required fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | Must be `1`. |
| `directory_url` | Explicit verified `ldaps://host:port` or `ldap+starttls://host:port` endpoint. |
| `base_dn` | The separately authorized provider namespace. |
| `helper_socket` | Clean absolute request-socket path, at most 107 bytes. Its filesystem ownership and root peer UID are checked before sending. |
| `custom_ca` | If true, use only the checked `ca.pem` in this directory; otherwise use system roots. |

Optional `search_mode` and `mapping` select the search strategy and LDAP
fields described under [Directory collection](#directory-collection).

The optional `plaintext_until` field must be a UTC RFC3339 timestamp ending in
`Z`. A nonempty value enables only the bounded private-literal-IP exception
above and requires `custom_ca: false`. Omission or an empty string keeps the
verified-LDAPS default. Null, malformed, expired and overlong exceptions reject.

The file is capped at 16 KiB. Unknown, duplicate, case-variant, missing and null
fields reject startup. There are no environment overrides or command-line secret,
binding, time, mode or protection switches. `ca.pem` is capped at 64 KiB and 32
certificate authorities; non-certificate content rejects rather than being
silently ignored. Configuration and CA trust are loaded once; restart the reader
after an approved change. The directory descriptor stays pinned for its lifetime.

The supervisor supplies `credentials.json` with exactly `bind_dn` and `password`
string fields, capped at 8 KiB. The reader reopens this fixed file for each
collection. Rotate it by replacing the file atomically inside the pinned
directory, not by replacing the directory or introducing a symlink. Project
secrets from the platform's credential mechanism or protected encrypted private
storage; never commit them or bake them into an image. Clearing the input byte
buffer is not a guarantee that the Go/LDAP runtime erases all secret copies.

The first poll starts immediately. Subsequent polls target 30 seconds from the
previous attempt's start, without overlap or catch-up bursts. Collection has
ten seconds. After a complete read the reader allows twelve seconds for
submission, including the
helper's maximum ten-second request and two seconds for client work, queueing
and receipt delivery. The whole attempt has a 22-second cutoff. A shorter
caller deadline or cancellation applies throughout. Search caps remain 256 entries per
page, 4,096 accounts and 8,192 groups. The helper independently rechecks the
snapshot, original observation age, authoritative bindings and protected floor.
The reader never caches a snapshot, resets its observation time, retries a lost
receipt or submits a partial collection. A missing receipt leaves the
commit outcome unknown. Any installed permit keeps its original expiry.

Runtime stdout is unused. Stderr receives one JSON outcome per completed
attempt: `collection_failed`, `submission_failed`, `rejected`, `shadow` or
`applied`, with bounded grant/denial counts. Shadow is not application access;
applied is a transaction receipt, not independent protected-floor acceptance.
No identities, addresses, policies, credentials or raw backend errors enter these
diagnostics. A diagnostic-write failure stops the reader. SIGINT/SIGTERM cancel
and join in-flight collection/submission. Exit 0 means help/version or orderly
cancellation, 1 means startup/runtime failure, and 2 means invalid arguments.

Tests cover bounded file parsing, atomic credential rotation, phase deadlines,
failed-read/lost-receipt recovery, fixed diagnostics and cancellation. An isolated
root test runner also launches the configured command as UID 65534 against an
in-memory synthetic TLS directory and a root-owned UID-checked helper socket.
That fixture verifies original group/inactive identity delivery, TLS rejection
before submission and helper rejection without leaking errors. It does not
qualify a production directory, a binding producer or the final firewall path.

The reader protects two boundaries: credential-bearing directory transport and
directory data crossing to the root helper. Verified TLS, checked private files,
fresh single-use submissions and kernel peer identity checks address substitution,
replay and diagnostic disclosure. Directory authority and privileged-helper
enforcement remain separate qualification gates; this command cannot prove them.

## RADIUS-only network evidence

Access points connect to the existing RADIUS service. The policy agent has no
UniFi/controller client and needs no controller account, API token or inventory
lookup. NAS identity, current session, actual VLAN and qualified IP ownership
must reach the agent through a router-trusted RADIUS-side integration. This
document specifies that integration; it does not claim a producer exists yet.

An Access-Accept is an authorization/placement reply, not proof that the NAS
applied the VLAN or that the device currently owns an address. A plain `radutmp`
or accounting-log reread is not a fresh observation either. The RADIUS-side
producer must preserve the original evidence times and expiry bounds rather
than renew them when exporting a snapshot.

[RADIUS accounting](https://www.rfc-editor.org/rfc/rfc2866.html) provides session
identifiers and Start/Stop records. Qualify fresh Interim-Update reporting and
the actual NAS attributes before relying on it. The integration must:

- Authenticate and authorize the NAS source at RADIUS, then authenticate the
  local export to the agent's privileged binding consumer. A directory writer
  cannot forge network evidence.
- Tie the canonical MAC, NAS and unique session identity to a current actual
  VLAN observation, not only a requested placement attribute.
- Handle Start, fresh Interim-Update, Stop, roaming, NAS restart, lost/delayed
  messages and session-ID reuse conservatively. Stop or conflicting evidence
  withdraws authorization; a replay cannot create a fresh lease.
- Deliver address ownership with source, original observation time, ownership
  identity and validity deadline. Verify the NAS reports the required address
  data rather than assuming that accounting includes it.
- Qualify native IPv4 and every permitted native IPv6 address, including
  address changes. [RFC 6911](https://www.rfc-editor.org/rfc/rfc6911.html) defines
  additional IPv6 RADIUS attributes; their presence in a standard does not
  establish AP support or complete reporting of SLAAC/privacy addresses.
  Prefix delegation or an NDP observation alone does not identify one device's
  current host address.
- Reject unknown address ownership, duplicate owners, conflicting sessions,
  unavailable VLAN evidence and expired observations. NAT counterparts come
  from reviewed translation maps, not independent fabricated ownership.

If accounting lacks a required field, source qualification remains incomplete.
Do not substitute controller access, inferred VLANs or guessed IPv6 ownership.
Any additional corroboration must be qualified on the RADIUS side and exposed
through that same trusted interface; it must not quietly add another agent
integration. NAS authentication also does not make a spoofable MAC into a
cryptographic device identity. Access-layer anti-spoofing remains a separate
router-owned requirement.

Enabling live accounting, choosing export credentials/identities and changing
NAS or router configuration require a separate reviewed deployment step. The
current implementation and tests do not enable them.

### Current DHCPv4 lease query

`internal/kea.ReadIPv4` is a prepared component for the trusted RADIUS-side
producer. It queries a local Kea daemon with `lease4-get-by-hw-address`; it is
not wired into either running command and does not produce `binding.Snapshot`.
There is no new controller API, service, dependency or network control agent.

The client checks the Unix socket's owner, permissions and ancestors, then
checks the connected daemon's kernel peer UID before sending the fixed query.
Trusted local options pin that UID, the subnet ID and IPv4 prefix. A query is
limited to ten seconds, 256 KiB and sixteen returned leases. Malformed,
duplicate, mismatched-owner or wrong-subnet evidence rejects the whole result;
absent, expired, declined or reclaimed leases yield no active addresses. An
unavailable socket never falls back to a CSV or cached result.

Each successful query records its start time as the conservative ownership
observation. Kea's original `cltt` and `cltt + valid-lft` remain the renewal and
expiry times. Requerying cannot extend that lease. Queries for different
devices are not one transaction: the producer must still reject ownership
conflicts and clip grants to both session freshness and original lease expiry.

The isolated Kea 2.6.3 fixture checks the real response format, unchanged expiry
on reread, and IP reuse by a different MAC. It starts without DHCP interfaces
and uses a synthetic, non-persistent database. Socket tests cover peer
substitution, unsafe permissions, cancellation, incomplete responses and source
loss. These checks do not qualify live VLAN placement or MAC anti-spoofing.

Deployment still needs the lease-commands hook and a protected local control
socket. The client is read-only; **Kea's socket is not**. Keep administrative
socket access away from the directory reader and device-policy editors. Kea
2.6.3 restricts its control-socket directory and requires `0750` permissions;
the fixture uses its documented `KEA_CONTROL_SOCKET_DIR` override to avoid
installed paths. See the [Kea DHCPv4 management API](https://kea.readthedocs.io/en/kea-2.6.3/arm/dhcp4-srv.html#management-api-for-the-dhcpv4-server)
and [lease commands](https://kea.readthedocs.io/en/kea-2.6.3/arm/hooks.html#the-lease4-get-by-lease6-get-by-commands).

### Accounting replay and IPv4 correlation

`internal/radius.Replay` checks the current-boot accounting history's JSON
schema, local service UID, service/tag, NAS source scope, timestamps and order.
The caller must obtain that history from an authenticated journal source. A
JSON document claiming those fields is not authenticated evidence, and a
truncated capture can omit a Stop even if its remaining entries look valid.
The installed source adapter must collect complete history, not a tail or an
active-session list. Replay rejects incomplete lines and bounded-input limits;
it cannot detect deliberate removal of complete entries by an untrusted caller.

Start anchors each session's duration. The NAS event timestamp can lead the
whole-second receiver timestamp by at most one second. It must also be within
five seconds of the delay-adjusted receipt. Evidence uses the earlier of the
event time and the adjusted receipt. This tolerance never extends a session
and does not apply to local journal ordering or future local receipts. Exact
duplicates and rereads preserve the original expiry. A Stop tombstone never reopens within
the same boot/NAS/session identity. Missing Starts, ID reuse and conflicting
current sessions withhold candidates. A fresh roaming overlap remains withheld
until the old session stops or expires. Malformed or wrong-source input rejects
the whole observation, without returning partial sessions.

`internal/radius.MatchIPv4` joins one fresh session with one current Kea lease
whose canonical MAC, reported IPv4, subnet and prefix agree. Multiple leases,
reassignment, absent ownership and stale queries produce no candidate. The
result retains the original DHCP renewal and expiry, and its lifetime ends at
the earlier of DHCP expiry or the ninety-second session-evidence deadline.
Session and ownership identities are opaque hashes, not raw accounting IDs.
A reread can observe a still-valid lease but cannot renew that lease or turn an
old accounting event into a heartbeat.

The result is `IPv4Candidate`, deliberately **not** `binding.Record` or
`binding.Snapshot`. A reported VLAN is only corroboration. No physical VLAN,
anti-spoofing or native IPv6 qualification is manufactured from these matches.
Tests cover Stop/replay, delayed and duplicate records, roaming, identity reuse,
lease reassignment and original expiry bounds, using synthetic data only.

### Local collection and shadow export

`internal/radius.CollectIPv4` now obtains accounting history from the local
system journal. It pins the root-owned `journalctl` executable, uses the actual
kernel boot ID and exact service, tag and numeric UID matches, and passes a
fixed environment and argument list without a shell. It reads oldest first,
without tailing, following or choosing an alternate journal source. Nonzero
exit, cancellation, stderr (including exit-zero warnings), oversized output or
invalid replay rejects the collection. See the [systemd journalctl manual
source](https://raw.githubusercontent.com/systemd/systemd/v257/man/journalctl.xml)
for field-match, output and ordering semantics.

The collector brackets two serial Kea lease passes with three journal reads.
JSON object field order and whitespace are normalized because `journalctl`
assembles fields from an unordered map; see its [JSON output implementation](https://github.com/systemd/systemd/blob/v257/src/shared/logs-show.c#L1165).
All fields, values, cursors and entry ordering are retained. Each normalized
history must extend the preceding one without changing its existing records,
provenance or current session cohort. Ownership, renewal and expiry
must agree across both lease passes. A Stop, roaming conflict, heartbeat change,
lease renewal or reassignment observed during collection rejects the result;
the next attempt starts from the sources again. Original session and first-query
lease times are retained. Clock conflicts, duplicate IP owners and expired
evidence also reject without partial candidates.

This detects observed races; it is not an atomic transaction across RADIUS and
DHCP. Changes after an observation remain possible. The journal is retained
current-boot history, not a durable session database or proof that no historical
record was lost. Missing Starts deny candidates. Rotation, NAS/service restart
and live source identity still need qualification. Bounds are 16 MiB of journal
output, 16,384 events, 4,096 replayed sessions and at most 256 candidate devices;
exceeding them fails closed rather than falling back to a tail or cache. Overall
collection is capped at thirty seconds, with each source read capped at ten.

`internal/radius.PublishIPv4` uses an existing root-private directory dedicated
to the collector on encrypted local storage. An exclusive file lock prevents
overlapping publishers. Before querying either source, it atomically replaces
`radius-shadow.json` with an incomplete, empty report. A collection failure
therefore cannot leave the preceding report marked complete. Successful reports
remain `mode: shadow` and `enforcement_ready: false`. The exporter rejects unsafe
existing files and writes through a private temporary file, file sync, rename
and directory sync. A failed filesystem operation returns an error; readers
must not treat a file's mere presence as a successful or current collection.

This is a distinct report schema, not `binding.Snapshot`; even renaming it to
`bindings.json` does not make the helper accept it. The standalone
`router-policy-collector` command invokes the collector, but neither the reader
nor helper consumes this report. Independent actual-VLAN/source qualification,
native IPv6 ownership and the installed shadow canary remain deployment gates.

Synthetic tests cover source loss, Stop/roaming during collection, journal
rewrites, lease reassignment, original expiry bounds, clock conflict, export
invalidation, unsafe output files and concurrent publishers. Run the pinned-ELF
subprocess fixture with `go test -race -tags integration ./internal/radius`
**without `-cover`**: a coverage-instrumented child emits a runtime warning when
its deliberately fixed production environment excludes `GOCOVERDIR`. The
collector correctly rejects that warning. Other tests can run with coverage;
the subprocess fixture explicitly skips that mode rather than accepting stderr
or inheriting test-only environment variables.

Before building an installable binary, use a patched supported Go toolchain.
Release builds use the compiler pinned in `.go-version`; compatibility tests
use the supported branches in `.github/toolchains.json`. See
[security maintenance](security-maintenance.md) and the
[Go release history](https://go.dev/doc/devel/release).

### Running the shadow collector

Build `./cmd/router-policy-collector` on Linux with a patched supported Go
toolchain and `CGO_ENABLED=0`. Static local-account lookup avoids depending on
an NSS directory service. The command runs once and exits; a deployment may
schedule it without overlapping runs.

```sh
router-policy-collector -config-directory /run/router-policy-collector
```

The existing configuration directory must be root-owned and private, with a
regular, single-link, root-owned `collector.json` readable only by root. Its
complete schema is illustrated below with documentation-only addresses:

```json
{
  "schema_version": 1,
  "mode": "shadow",
  "radius_user": "freerad",
  "nas_prefixes": ["198.51.100.0/24"],
  "kea_user": "_kea",
  "kea_socket": "/run/kea/kea4-ctrl-socket",
  "subnet_id": 22,
  "ipv4_prefix": "192.0.2.0/24",
  "vlan": 22,
  "maximum_devices": 16,
  "output_directory": "/var/lib/router-policy-collector"
}
```

Service names resolve to non-root local accounts; numeric IDs are not portable
between installations. NAS prefixes describe authenticated RADIUS senders, not
device networks. The subnet, prefix and VLAN must match the one observed scope.
Unknown or duplicate keys, extra command arguments, noncanonical prefixes and
an enforcement mode are rejected. Configuration takes no credentials,
environment overrides, executable paths or helper connection.

The output directory must already exist, root-owned and mode 0700, on encrypted
local storage. The command writes only its private shadow report and prints
counts, never device identities or upstream diagnostics. Exit codes are 0 for
success, help or version, 1 for runtime/output failure, and 2 for invalid use.
Its fixed deadline is thirty seconds, with five-second source-read deadlines.

A capability-free root service can connect to a Kea-owned socket with mode
0660 and the local Kea supplementary group; the socket parent must remain
Kea-owned and not writable by that group or others. Do not grant this group to
the unprivileged directory reader: the Kea socket is an administrative API even
though this client issues only the fixed read-only lease query. The collector
needs filesystem access to that socket and the local system journal, but no
IP network listener, Internet access or firewall capability.

The command and its tests are source implementation, not proof of an installed
service. A deployment still needs an authenticated release artifact, reviewed
service isolation, journal retention/restart qualification and a live shadow
comparison. Shadow output never satisfies the enforcement binding contract.

### Optional host IPv4 placement checks

The collector accepts an optional root-owned `host_placement` object in
`collector.json`. Omission preserves the existing collection and report shape.
For example, a deployment with a VLAN link named `edge22` on `edge0` can add:

```json
"host_placement": {"interface": "edge22", "parent": "edge0"}
```

The optional third field, `binding_mode`, selects the shadow evidence model;
omission or `"reachable_neighbor"` keeps the strict default described below.
Empty, null and unknown modes reject. The VLAN comes from the existing collector
scope. Both links must be Ethernet links with UP and LOWER_UP flags. The child
must be operationally UP, use 802.1Q with the configured VLAN ID, and name the
pinned parent. Bridged/VRF-enslaved and cross-namespace links reject. Child and
parent indices are checked across reads; changed geometry rejects collection.

The capability-free observer pins the root-owned `/usr/bin/ip` ELF descriptor
and runs only fixed JSON link/IPv4-neighbour `show` operations. Reads are bounded
by three seconds and four MiB, with limits of 256 links and 4,096 neighbours.
Warnings, malformed/duplicate JSON, conflicting identities or source failure
return no observation. No shell, active probes, neighbour writes, additional
daemon, controller API or new dependency is involved.

In the strict default, only REACHABLE neighbours with a matching current MAC/IP
can propose a binding.
The observer subtracts kernel confirmation age, plus one second for rounding,
from query start. It does not treat `used`, a cache reread or DHCP renewal as
new neighbour confirmation. The age fields are seconds in
[iproute2's neighbour formatter](https://github.com/iproute2/iproute2/blob/main/ip/ipneigh.c).
Confirmation must follow the current session Start. Stale, missing, permanent,
proxy and externally managed/offloaded entries provide no binding. An idle
device can therefore lose its proposal until ordinary permitted traffic
refreshes reachability; this implementation adds no permit or probe to do so.
Live idle-device availability remains a qualification item before enforcement.

#### Opt-in DHCP/packet-guarded IPv4 shadow mode

The source also supports this explicit, root-owned configuration:

```json
"host_placement": {
  "interface": "edge22",
  "parent": "edge0",
  "binding_mode": "dhcp_packet_guarded"
}
```

This mode proposes an expected IPv4 tuple from the fresh authenticated RADIUS
session and current authoritative Kea lease on the verified host VLAN path. It
does not independently prove the client's attachment. An absent ARP entry or
a matching dynamic REACHABLE, STALE, DELAY or PROBE entry does not withhold the
proposal. Confirmation age, including confirmation before a new session Start,
is not an ownership heartbeat and contributes no deadline. Cache rereads never
renew the original session or DHCP expiry.

A candidate IP seen on another interface, a different MAC, duplicate identity,
malformed evidence, unresolved/failed/permanent state or managed/proxy/offloaded
entry still withholds the proposal or rejects the source. Both host reads and
the existing RADIUS/DHCP rechecks remain mandatory. Stop, reassignment, renewal
during collection, expired evidence, changed VLAN geometry and source failure
still deny. Unrelated neighbour entries do not grant or revoke that device.

Reports identify this mode with `placement_mode: "dhcp_packet_guarded"` and use
mode-specific generation and ownership identities. Strict-default reports keep
their existing shape. Both modes remain shadow-only: there is no helper-feed
export or enforcement option. Existing releases must not be assumed to support
the new field; publishing, package pinning and installed-service qualification
remain separate deployment steps.

Before any future enforcement, qualify the exact interface/MAC/IP ingress
guards and actual destination-MAC checks at final egress for native and reviewed
translated paths. Those guards are prerequisites, not enabled by this mode.
Dropping recent ARP confirmation accepts less independent placement evidence;
it does not remove MAC-cloning risk or strengthen MAC-based authentication.
The shadow mode only proposes IPv4 addresses. The enrolled enforcement
publisher can separately qualify [exact IPv6 addresses](live-wan.md#managed-ipv6-clients)
from authenticated session reports and confirmed NDP observations.

#### Shared collection and deployment boundary

Placement is read twice around the lease recheck. Both reads must satisfy the
selected model. A proposal keeps the earliest original session and DHCP
deadline, plus the neighbour-confirmation deadline in strict mode. The report
adds `placement_checked`,
`placement_withheld` and `proposed_bindings`, but retains its distinct shadow
schema and `enforcement_ready: false`. The binding loader rejects the report
even if renamed to `bindings.json`; there is no authoritative-export switch.

The observer needs the host network namespace and AF_NETLINK in addition to
the collector's existing Unix-socket access. A private-network/AF_UNIX-only
unit cannot use this option. Service isolation and an authenticated release
must be reviewed before deployment; retain the empty capability bounding set,
deny IP socket families and keep the directory reader away from these sources.
Synthetic native tests read an actual Debian VLAN/neighbour table after the
fixture drops all effective and bounding capabilities. They do not qualify a
live NAS, journal retention, first-hop controls or the installed firewall.

MAC and ARP remain spoofable. Deployments using this model must explicitly
accept that device-identity limitation or supply stronger access-layer controls.
Agreement among RADIUS, DHCP and neighbours is not cryptographic authentication.
