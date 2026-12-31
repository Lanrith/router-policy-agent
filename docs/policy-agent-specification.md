# Lanrith Policy Agent specification

**Target design · first release · 31 December 2026**

Lanrith makes two separate decisions about a device.

1. **May it join, and on which network?** Local FreeRADIUS asks remote
   RADIUS first and records accounting locally. On a verified remote
   rejection, FreeRADIUS either rejects the device or admits it locally
   according to the owner's settings. The owner can use a fixed network
   on an SSID or switch port, or dynamic VLAN assignment through RADIUS.
   Every admitted device receives the ordinary access and router services
   of the network it actually joins.
2. **What extra traffic may it initiate or receive?** A directory administrator
   can grant access to an enrolled device by changing a group in Authentik,
   Active Directory or Samba AD. Only a verified remote acceptance can
   qualify a device to supply its own grants. The agent also verifies the
   live session and address before adding a time-limited permission. **No
   corresponding allow rule, delegation rule or placement group is required
   on the router.**

This is the design to implement and qualify. It takes precedence over conflicting
implementation notes for future work. It does not assert that any existing build
meets these requirements. The decision rules, failure responses, limits and
required procedures apply even where phrased as instructions. Sections 9–10
summarize how to demonstrate them. Examples, diagrams and suggested internal
mechanisms illustrate the contract. Optional features must meet the same
requirements wherever enabled.

| Find a decision | Find a verification procedure |
| --- | --- |
| [1. Scope and ownership](#1-scope-and-ownership) | [8. Operations and diagnostics](#8-operations-and-diagnostics) |
| [2. Firewall decisions](#2-firewall-decisions) | [9. Acceptance criteria](#9-acceptance-criteria) |
| [3. RADIUS and enrollment](#3-radius-and-enrollment) | [10. Test plan](#10-test-plan) |
| [4. Directory policy](#4-directory-policy) | [11. Regression history](#11-regression-history) |
| [5. Time and revocation](#5-time-and-revocation) | [12. Migration and release](#12-migration-and-release) |
| [6. Enforcement and translation](#6-enforcement-and-translation) | |
| [7. Failure handling](#7-failure-handling) | |

## 1. Scope and ownership

### What success looks like

A camera joins the devices VLAN. Its active directory account directly belongs
to a group allowing the whole home VLAN to initiate TCP/443 to it. An owner
rule blocks one home host from the camera, another already allows a monitoring
host, and the default is deny. All other home hosts can now reach the camera on
443. The blocked host still cannot. Removing the membership ends the added
connections, including live downloads. Monitoring continues. A second camera
without that grant gains nothing.

The same administrator can allow the camera out to the Internet, or explicitly
allow a remote peer to initiate to its routed IPv6 address. Each direction needs
its own initiation permission. Responses are part of the original flow.

### Responsibilities

| Authority | Owns | Cannot do through this interface |
| --- | --- | --- |
| Router owner and Lanrith | Static decisions and their order, protected paths, topology, routes, translations, anti-spoofing, component enablement, trust roots and operational limits | Make ordinary access depend on agent liveness by enabling this feature |
| Local FreeRADIUS | Validate NAS requests, query remote RADIUS, apply the reject action, return the admission decision with any authorized VLAN assignment, and record accounting | Issue firewall grants or depend on a healthy firewall agent |
| Remote RADIUS service | Decide upstream authentication and supply a VLAN for dynamic assignment when configured | Supply firewall grants or override Lanrith admission settings |
| Network access server (NAS), such as a switch or access point | Apply admission, use the configured SSID or port network or apply a dynamic assignment, and report session evidence | Establish IP ownership by an authentication response alone |
| Directory policy administrators | Active device identities, direct memberships and the complete content of additive grants | Override a static decision, assert a live session or install executable firewall code |
| Local network evidence providers | Attest actual attachment, address ownership, current WAN and translation state | Grant access or extend a directory lease |
| Agent | Join evidence, validate policy, publish and withdraw only its permissions, explain decisions | Decide logins, move clients, rewrite the firewall or make router readiness depend on it |

The upstream policy administrator is trusted to authorize **any otherwise
unmatched routed flow with a qualifying endpoint**, including wide permissions.
This is meaningful authority. Compromise can expose enrolled services or permit
lateral access to peers. Owners must express mandatory restrictions as static
rules or protected boundaries. An implicit default deny alone does not protect
a service from an authorized upstream grant.

```mermaid
flowchart TD
    N[Switch or access point] -->|Access and accounting| R[Local FreeRADIUS]
    R -->|Admission response| N
    R <-->|Authentication| U[Remote RADIUS]
    O[Lanrith configuration] -->|Admission settings| R
    R -->|Local session records| B[Binding verifier]
    L[Attachment and address facts] --> B
    B --> P[Policy agent]
    D[Directory] -->|Groups over LDAP with TLS| P
    O -->|Topology| P
    O -->|Static program and fallback| F[Forwarding path]
    P -->|Expiring permissions only| F
```

Only an admission request waits on RADIUS. Forwarded packets never wait on
LDAP, RADIUS, a userspace verdict, DNS, a log write or a healthy agent.
The router must boot, admit clients, forward and recover with the agent
absent, hung, restarting or unconfigured.

### Explicit exclusions

- The firewall agent never handles credentials for joining the network or
  takes over FreeRADIUS. No Change of Authorization, forced disconnect,
  VLAN creation, switch configuration or controller writes. Losing a grant
  cannot trigger a new login or move an existing session.
- No dynamic denies, quarantine, forced redirects, device-wide default block,
  or loss of static access on enrollment, disablement, conflict or expiry.
  Removing a grant cannot revoke an independent permission.
- No router input/output grants, management listener changes, DHCP, DNS, NTP,
  route, interface, bridge, NAT mapping, port forward, neighbour or offload
  reconfiguration. No granting access around protected service paths.
- No claims about traffic that never traverses Lanrith, including ordinary
  same-VLAN switching, alternate gateways and application-level authorization.
- No editing owner files, installing remote scripts, rebuilding the image per
  rule, maintaining per-device owner allowlists or requiring a list of delegated
  VLAN pairs. No global flush, startup forwarding gate or IP-based quarantine.

## 2. Firewall decisions

### The reference behavior

For the same topology, packet, connection history and static program, compare
against Lanrith with the integration disabled. Preserve **every independent
allow and every explicit or mandatory refusal**, including reject behavior,
state handling, logging, rate limits and later checks. Only the fallback for
unmatched routed traffic can acquire an extra allow. A final configured
`default: deny` is still a fallback. An ordered rule matching all traffic with
`action: deny` is an explicit decision. The agent must never infer this
distinction by deleting or moving a drop rule.

Use Lanrith's normal first-match and state semantics. An earlier static allow
continues to win over a later overlapping deny where Lanrith orders them that
way. A guard or later check which would still veto that allow remains binding.
A static rule that explicitly rejects a reply remains effective.

| Independent Lanrith result | Active matching contributor | Required outcome |
| --- | --- | --- |
| Outside routed scope or protected refusal | Either | Original behavior, no agent action |
| Ordered deny or reject | Either | Same denial or rejection |
| Static allow or independent return permission | Either | Allow under static ownership, no agent dependency or cleanup |
| Unmatched, fallback deny | Yes | Allow this flow subject to all remaining Lanrith checks |
| Unmatched, fallback deny | No, invalid or expired | Reach the unchanged fallback |
| Return or continuation whose sole basis was a grant | No surviving authorization | No inherited permit, including through conntrack or translation |

```mermaid
flowchart TD
    A[Packet in either direction] --> B{Eligible routed path?}
    B -->|No| Z[Unchanged Lanrith path]
    B -->|Yes| C{Independent Lanrith decision?}
    C -->|Allow or refuse| Z
    C -->|Unmatched| D{New initiation or proven continuation?}
    D -->|No| F[Original fallback]
    D -->|Yes| E{Current grant for this initiation and binding?}
    E -->|No| F
    E -->|Yes| G[Provisional dynamic allow]
    G --> H[All later Lanrith guards and final identity checks]
    H --> I{Still authorized?}
    I -->|Yes| J[Forward]
    I -->|No| K[Honor guard or original fallback]
```

“Independent” excludes a generic established/related shortcut made possible
only because the agent admitted the first packet. A static rule for new
connections must not accidentally turn a dynamic flow into a permanent
permission. Test the original initiation and current packet together. If a
new static permission independently covers a flow, preserve its access when
the grant expires. The integration must distinguish these cases before
enabling enforcement.

Evaluate a live flow on each owner revision. A rule matching only a new SYN
does not by itself cover an existing transfer. If Lanrith would preserve a
previously independent connection across the change, so must the integration.
If independent coverage ends, a continuation needs an unbroken, proven
authorization for the same flow. A later grant cannot revive retired state.

### Which endpoint authorizes a flow

A contributor is a particular direct membership, group rule and live binding
of the device named by that rule. For an initiation from A to B, evaluate
the union of A's `from_device` rules matching B and B's `to_device` rules
matching A. Each contributor requires a qualifying device on its own side.
One sufficient contributor wins even if both devices are enrolled. An ordinary
peer requires no account, session or agent classification.

- With no qualifying endpoint, the result is always the independent Lanrith
  behavior. An entire peer VLAN can initiate to an enrolled device without
  bringing that VLAN under agent control.
- Distinct valid contributors combine by union. Removing one never shortens
  another. Removing the last ends dynamic access in both directions.
  A narrower surviving grant keeps only its own subset.
- An address selector describes a location. A group rule follows the device
  through verified address changes. Permission belonging to a previous
  device never transfers to the next holder of its address. A peer explicitly
  selected by address can still match the new holder in a **new** connection.
- An independently authorized peer may still reach a disabled device as an
  ordinary peer. Account disablement removes that device's authority. A
  mandatory isolation requirement belongs in Lanrith.

## 3. RADIUS and enrollment

### One-time router configuration

The operator chooses admission settings and, separately, disabled, shadow
or enforce mode for dynamic firewall policy. The operator identifies trusted
directory and session sources, provisions read-only credentials and certificate
trust, maps provider attributes and NAS attachment identifiers, and selects
operational limits. Lanrith supplies its existing topology, protected paths,
WAN state, translation facts and firewall integration version. Control-plane
connectivity is an owner prerequisite. The agent cannot grant itself access
to its providers.

No owner copy of a directory group, device, peer, application, direction,
service port or permission is required. A new upstream rule on existing
infrastructure must work on the next eligible refresh without a router
edit, reboot or rebuild.

### Local RADIUS admission

FreeRADIUS on Lanrith is the NAS-facing endpoint for wired MAC authentication
bypass (MAB) and wireless MAC authentication. It receives authentication and
accounting on the configured service addresses (normally UDP 1812 and 1813).
It proxies authentication to the trusted upstream service. Local accounting
is sufficient for the agent. Upstream accounting replication is optional and
cannot block local session recording. There is no dependency on an upstream
accounting API, directory policy reader or firewall writer to answer a NAS.

FreeRADIUS makes the final decision sent to the NAS independently of
the policy agent. A device without a policy directory account
can join whenever RADIUS permits it. It receives ordinary network access
and may be a peer in another device's grant.

The owner configures trusted NAS clients, authentication, the upstream
service, placement and the FreeRADIUS action on a verified upstream
`Access-Reject`. A scope can cover an authenticated NAS or distinguish
individual SSIDs or wired ports on it. Select exactly one policy from
trusted request evidence before contacting the upstream. Reject conflicting
scopes at configuration time. If the request cannot distinguish scopes with
different policies, refuse admission. Never infer the policy from a vendor
name, a MAC address alone or the presence of a VLAN in the reply.

The setting names below are illustrative. Placement and the action on
rejection are independent choices.

| Owner choice | Effect |
| --- | --- |
| `on_upstream_reject: reject` (default) | FreeRADIUS returns `Access-Reject` to the NAS. No new session or grant. |
| `on_upstream_reject: accept_local` | FreeRADIUS returns its own `Access-Accept` for the configured local service. Record the admission as `local_default`. This session can never supply firewall grants. |
| `placement: fixed` | The SSID or switch port selects the network. FreeRADIUS sends no VLAN override on any acceptance. |
| `placement: dynamic` (default) | The NAS applies the VLAN returned by FreeRADIUS. Require an approved upstream assignment unless the owner explicitly permits NAS placement when it is absent. |
| `outage_cache` (off by default) | Allow narrowly scoped, time-limited reuse of a prior upstream admission during a provider outage. Never populate it from a local default. |

#### Fixed and dynamic placement

Support both modes on wired and wireless attachments in the same deployment.
For fixed placement the network is configured on the access point or switch.
The owner may also declare an `expected_network` in Lanrith for that scope.
Compare any upstream assignment with that network's VLAN mapping on this
attachment. This check never changes the SSID or port configuration.

| Placement | Upstream Access-Accept without a VLAN | Upstream Access-Accept with one well-formed VLAN | Local acceptance after upstream rejection |
| --- | --- | --- | --- |
| Fixed, expected network declared | Accept without a VLAN override. | If the VLAN matches the expected network, strip the assignment and accept. Reject a mismatch or an assignment that cannot be matched. | Accept without a VLAN override. |
| Fixed, no expected network declared | Accept without a VLAN override. | Strip the assignment and accept. Record that the upstream VLAN was ignored. | Accept without a VLAN override. |
| Dynamic | Reject unless the owner explicitly permits the NAS default on omission. In that case accept without a VLAN override. | Return exactly one approved assignment. Reject an unknown, disallowed or unusable VLAN. | Use the owner's explicit local placement choice described below. |

In the [test topology](#test-harness-and-oracle), suppose the upstream
assigns the `devices` VLAN. Reject that assignment on a fixed `home` port.
On a fixed port with no declared network, accept without VLAN attributes.
On a dynamic port approved for `devices`, assign that VLAN. A locally
detected mismatch never invokes `accept_local`, even when enabled.

Validate a supplied [VLAN tunnel attribute set](https://www.rfc-editor.org/rfc/rfc3580.html#section-3.31)
before using or stripping it. Require one coherent set with `Tunnel-Type`
VLAN, `Tunnel-Medium-Type` IEEE 802 and `Tunnel-Private-Group-ID` encoding
a VLAN ID from 1 to 4094. Reject malformed, partial, duplicate or conflicting
sets in both modes. Strip all placement attributes when returning no
override. When assigning a VLAN, validate it against the existing networks
allowed on that attachment and construct the approved set locally.

For dynamic placement with `accept_local`, choose `default_placement: network`
to assign the VLAN of an approved existing local network, or
`default_placement: nas` to omit the override on hardware with a configured
default. Never use the rejected service's VLAN. Reject missing, ambiguous
or incompatible settings at configuration time, including an unresolved
`expected_network` or a local VLAN override on a fixed scope. If a declared
mapping becomes unavailable at runtime, reject new admissions on that
scope until it is restored. Never silently drop the configured constraint.

Changing placement mode affects subsequent admissions. Invalidate that
scope's cache and recheck affected grants against the current topology.
Keep the original decision and verified placement for each existing session.
Never reinterpret a stripped VLAN as an assignment or move an attached
device. Retire grants whose placement can no longer be verified.

#### FreeRADIUS decision after rejection

Select the owner's policy for the authenticated NAS and validate eligibility
for any local service before consulting remote RADIUS. Query remote RADIUS
even when local access is permitted. Apply `on_upstream_reject` only to a valid
`Access-Reject` for this transaction. Clear any matching outage cache entry
before applying either action. A timeout, challenge, failed integrity check
or unusable `Access-Accept` never triggers this choice.

The rejection ends the request for the upstream service. With `accept_local`,
FreeRADIUS independently authorizes ordinary local network access. Construct
the NAS response from the owner's local settings. If local admission or
placement cannot be authorized, reject. Never copy upstream rejection
attributes into an acceptance, report upstream success, retry rejected
credentials or send a rejection followed by an acceptance to the NAS.
See [RFC 5080, section 2.6](https://www.rfc-editor.org/rfc/rfc5080.html#section-2.6).

For example, a camera admitted locally on a fixed SSID joins that SSID's
network. Its group membership cannot grant viewers access to the camera
through this session. A scope configured with `reject` refuses the device
on the same upstream result.

A generic rejection cannot distinguish an unknown device from a disabled
account or failed credentials. Never infer the reason from reply text.
Preview the ordinary access available on every affected SSID and port.
Flag unknown NAS settings. In particular, `accept_local` on a fixed trusted
SSID allows a rejected device onto that trusted network. Use `reject`
wherever upstream rejection must prevent joining altogether.

```mermaid
flowchart TD
    A[MAC access request] --> B{Trusted NAS and valid request?}
    B -->|No| X[Discard or reject]
    B -->|Yes| C[Select NAS policy and query remote RADIUS]
    C --> D{Result?}
    D -->|Access-Accept| P{Placement checks pass?}
    P -->|No| R[Return Access-Reject to NAS]
    P -->|Yes| E[Upstream admission with approved placement]
    D -->|Verified Access-Reject| F{FreeRADIUS action on rejection?}
    F -->|accept_local and authorized| G[Local Access-Accept without own grants]
    F -->|reject or unavailable local service| R
    D -->|Timeout| H{Opted in and valid wired cache hit?}
    H -->|Yes| I[Admit under the cached placement policy]
    H -->|No| X
    D -->|Invalid or challenge| X
    E --> J[Apply normal network rules and services]
    G --> J
    I --> J
    E --> K[Check live evidence for directory grants]
```

#### Request and response rules

1. Authenticate the NAS client and upstream response independently, using
   distinct protected credentials. Require the configured message integrity
   checks and correlate replies with the exact request. Ignore unauthenticated
   senders. Normalize valid unicast MACs and check agreement between the
   station identifier, username and MAC credential. Reject missing, conflicting
   or duplicated identity fields. Reject EAP, CHAP and unsupported challenges
   on this MAC-only path. Local admission never relaxes these checks.
2. Forward the validated request once per logical transaction. Deduplicate
   retransmissions. Bound upstream wait and local processing inside the NAS
   retry budget. A late reply cannot change a completed decision. Apply the
   [placement checks](#fixed-and-dynamic-placement) before replying. Failed
   checks permit neither local nor cached admission.
   Never forward arbitrary attributes that could change network policy.
3. Record the upstream result and the final FreeRADIUS response separately.
   For each admission record its source (`upstream`, `local_default` or
   `outage_cache`), request correlation, authenticated NAS, device, attachment,
   placement mode, configured expectation, upstream assignment if supplied,
   assignment sent to the NAS if any, and validity. Bind the accounting
   session to that decision using a NAS-supported correlation value or
   equivalent unambiguous evidence.
   Derive the canonical device key from the authenticated subject using the
   configured mapping. Never take it from an unverified accounting field.
   Neither the NAS-facing `Access-Accept` nor a matching MAC and VLAN proves
   upstream acceptance. Failure to record or correlate evidence prevents
   extra grants without interrupting a valid admission.
4. Only an upstream-accepted session can supply its own directory grants.
   Local and cached admissions start with the access of the network they
   joined. A directory match alone cannot promote them. Re-evaluate upon
   a fresh correlated upstream acceptance and verified current accounting.
   A device already on a verified upstream session may qualify when its
   directory record appears, provided all live evidence still agrees.
   A verified change to local or cached service retires the prior episode
   even if IP, MAC and port remain unchanged. If a new admission cannot be
   distinguished from a continuing session, withhold affected grants until
   the ambiguity clears. An unrelated failed login cannot retire a session.

#### Access after joining

For **every** admitted device, use the ordinary access rules in Lanrith
for the actual LAN or VLAN. Do not add an implicit Internet permit, special
guest filter, onboarding allowlist or blanket deny. Preserve router-provided
DHCP, DNS and NTP where enabled for that network, including before an IP
binding exists and during policy outages. Lanrith supplies their service
paths independently of routed grants. Never expose a disabled listener or
bypass an explicit owner restriction. Flag a configuration that promises
these services but blocks them.

An unknown laptop on `home` can reach the enrolled camera in section 1
because the camera grants access to the entire home VLAN. The laptop cannot
itself contribute any permissions. Without another endpoint's grant, the
laptop has exactly the ordinary access of that network. Landing on a
different VLAN changes which network rules and peer selectors match.

#### Provider outage

Treat a timeout separately from a rejection. Regardless of the configured
reject action, the only outage exception is an explicitly enabled,
unexpired cache hit. Require a previous valid upstream accept for this exact
wired NAS, Ethernet port and MAC under the same admission configuration.
Record the placement mode with the decision. Use only evidence available
to FreeRADIUS independently of the firewall agent.

- **Fixed port.** Require authoritative evidence of the port's network
  at the original acceptance and again at reuse. Verify that the port
  configuration is unchanged and the network still matches any declared
  expectation. A configured expectation alone, an ignored VLAN or a prior
  DHCP lease cannot prove this. On a hit send no VLAN override.
- **Dynamic port.** Reuse only the original explicitly assigned VLAN while
  it remains approved on that port. Return that same assignment. An
  acceptance using the NAS default on omission cannot populate the cache.

Discard the matching entry if the required proof is missing, stale or
conflicting, or if the network or placement mode changes. A fresh admission
that cannot qualify for caching also clears any previous entry for the key.
Use a 300-second maximum from acceptance, shortened by any earlier upstream
session limit. Check the deadline when replying. Hits and retries never
extend it. Reject cold misses, wireless attempts and changes of attachment.
Clear the matching entry on rejection, invalid placement or challenge.
Invalidate on restart or admission-policy change. Malformed or unauthenticated
responses cannot qualify as outage evidence.

The cache controls whether a new admission can be answered. Cache expiry
does not disconnect existing clients or extend the firewall evidence lifetime.
An upstream outage must never itself stop established ordinary forwarding.

### Directory source

Support Authentik over its LDAP provider, Microsoft AD and Samba AD via
read-only LDAPS or verified StartTLS. Ship example mappings and a connection
and schema check for each. Verify server name, chain and allowed endpoint
before bind. Never downgrade or follow referrals to an untrusted service.
Reload rotated credentials without extending existing grants.

| Normalized record | Required data and checks |
| --- | --- |
| Device | Directory issuer, immutable object ID, explicit active status, unique canonical device key bound to the authenticated endpoint, expected MAC or equivalent verified link identity |
| Group | Issuer, immutable object ID, direct member references, optional single policy value on the original group |
| Snapshot | Issuer, source revision or consistency proof, collection start, completeness and freshness, normalized content digest |

Use explicit schema mappings for search bases, scopes, object classes, ID
encoding, eligibility, device key, membership and policy attribute. For AD
profiles support binary `objectGUID` and account-control flags. For Authentik
verify that the chosen ID survives renames and the provider exposes original
group attributes. Distinguish human users from enrolled device records.
Names, DNs, OU location, user-supplied metadata and group prefixes confer no
authority. Restrict write rights over all eligibility and policy fields,
including membership, to authorized administrators.

Read both account and group scopes completely. Support bounded ordinary
search and [LDAP paging](https://www.rfc-editor.org/rfc/rfc2696.html).
Discard incomplete attempts before retrying. Require terminal success, every
continuation, complete member ranges and consistent membership edges. Detect
a change across reads via a provider revision or a bounded second consistent
read. A paging cookie alone is insufficient. Fail on conflicting revisions,
referrals outside scope, truncation, repeated cookies, ambiguous record IDs
or lost scope visibility. If distinct verified records claim the same device
key, withhold that device's grants and preserve unrelated devices. Require
source qualification for replication delay, ACL visibility and complete
deletion reporting. Never use a stale replica to undo a newer withdrawal.

Only direct group membership confers access. Ignore nested links, cycles,
inherited attributes, virtual groups and device-local rule values. Resolve
references to stable IDs within the trusted domain. No placement group is
needed. An absent policy attribute contributes nothing. Removal in a verified
complete snapshot withdraws that group's previous contributions.

### Accounting and session evidence

Ship a reference adapter for the local FreeRADIUS accounting journal. Verify
boot, service identity, system credentials, authenticated NAS and record
format using trusted metadata. A log line claiming the correct identity
is insufficient. Read from an authenticated checkpoint or complete current
history with an unbroken sequence. Reconstruct Start, interims, Stop and
admission provenance before publishing any bindings. Validate journal
rotation, retention and loss detection. If continuity cannot be proved,
withdraw the affected scope and wait for fresh verified sessions or an
authoritative resynchronization. On restart require current confirmation
before reopening access. Keep acknowledgements independent of policy work.

An **optional** remote adapter may supply the same normalized session
evidence over a mutually authenticated feed or read-only API. It must prove
the admission source and placement just as the local adapter does. Configure
one authoritative stream per scope. Never combine duplicate reports into
a longer lease or silently switch to a weaker source. Do not assume any
given provider offers such an API. Require these properties of the feed.

1. Bootstrap from an authoritative current-session snapshot with source epoch,
   complete scope, high-water cursor and original Start and latest observation
   for each live session. Subscribe from that cursor without a gap. Reject a
   catch-up that is already stale. Do not enable positives until caught up.
2. Consume ordered updates with a resumable cursor and source heartbeat.
   Authenticate the exporter, router scope and NAS provenance. Bound pages,
   backlog, retries and request times. A stream heartbeat proves connectivity
   only. The exporter must attest actual NAS reports and account for buffering.
3. Apply each update idempotently. Persist the cursor together with retirement
   and replay history. An identical duplicate never renews a session. A gap,
   changed content at one sequence or reset without a new epoch invalidates
   the affected scope. Resnapshot before trusting it again.
4. A warm restart must obtain fresh source confirmations. A disk cache,
   old accounting tail or unqualified active-session list cannot reopen access.

Both adapters map [RADIUS accounting events](https://www.rfc-editor.org/rfc/rfc2866.html)
to Start, Interim-Update, Stop and NAS lifecycle events. This synthetic
normalized Interim illustrates the required information, including metadata
added by the trusted adapter. The admission fields come from the correlated
decision, never from an unverified claim in an accounting message.
Here `vlan` describes observed placement. Never fill a missing observation
from a requested, stripped, expected or returned VLAN.

```json
{
  "schema": 1,
  "issuer": "lanrith-local-radius",
  "epoch": "journal-19",
  "cursor": 514,
  "kind": "interim",
  "nas_id": "ap-west",
  "nas_epoch": "boot-7",
  "session_id": "s-41",
  "admission_id": "accept-928",
  "admission_source": "upstream",
  "placement": "fixed",
  "device_key": "device-82",
  "mac": "02:00:00:00:00:82",
  "attachment": "west-radio-1/devices",
  "vlan": 20,
  "addresses": ["10.20.0.82", "fd20::82"],
  "started_at": "2026-12-22T10:00:00Z",
  "session_seconds": 60,
  "event_at": "2026-12-22T10:01:00Z",
  "received_at": "2026-12-22T10:01:01Z",
  "delay_seconds": 1
}
```

The router records its own receipt separately. Scope session IDs by issuer,
NAS, NAS boot and session incarnation. Maintain the original Start, duration
and stable binding identity. An interim requires a known live Start or
authoritative snapshot, consistent origin and advancing evidence. A Stop needs
only verified provenance and an unambiguous session reference. Retire that
incarnation even when its clock is suspect. Never reactivate it from a delayed
Start or interim. NAS Off/On or restart retires that NAS's prior epoch. Resolve
uncertain reuse with a new verified incarnation. Access-Accept, a requested
VLAN or an authentication log alone is insufficient.

### Binding a device to packets

Eligibility requires **all** of the following for each address used.

1. Exactly one active directory device matches the authenticated subject.
   Verify the device key and link identity together. If a site uses MAC-based
   authentication, document that MAC cloning is possible and qualify access
   layer source protection. A human login alone cannot enroll a device.
2. Correlate exactly one current upstream-accepted session to the actual
   SSID or switch port and its VLAN or untagged network. If accounting
   omits placement, require equivalent trusted evidence linking this
   session to that attachment and network. Join it to the router interface,
   parent and routing domain. A VLAN number can repeat on different trunks.
   The network must be eligible on the attachment and match any declared
   fixed expectation or dynamic assignment sent to the NAS. An ignored
   upstream VLAN imposes no constraint and proves no access. Recheck after
   collecting ownership. Unknown or conflicting placement prevents grants
   and preserves ordinary access on the actual network.
3. Corroborate IPv4 via an authoritative current DHCP lease or equivalent
   trusted exact address binding, scoped to the correct subnet and endpoint.
   Reject expired, released, declined, disputed or reassigned addresses.
   Support static addresses only with equivalent independent ownership proof.
4. Verify each IPv6 address separately. Require an authenticated exact report
   plus current link evidence matching the device after session start, or
   equivalent authoritative address enforcement. Test actual NAS support for
   [RADIUS IPv6 attributes](https://www.rfc-editor.org/rfc/rfc6911.html).
   Never infer ownership of a whole /64, a privacy address or a derived
   interface ID. ARP, NDP, DNS and passive traffic alone cannot enroll.
5. Check the resulting interface, network, address and link identity on the
   actual data path, including delivery to the device. Reject an unsupported
   attachment for dynamic grants if these checks cannot be enforced. Preserve
   independent paths. No probes or opening bootstrap access to obtain proof.

Bind a grant to an **ownership episode** consisting of the verified device,
session incarnation, attachment, exact IP and ownership generation. A new
episode cannot inherit packets, flow state or a grant from the old one.
A renewal with unchanged, continuous ownership can retain the episode. Loss
of one privacy address need not affect IPv4 or another proven IPv6 address.

```mermaid
sequenceDiagram
    participant NAS as Switch or AP
    participant FR as Local FreeRADIUS
    participant AAA as Remote RADIUS
    participant Dir as Directory
    participant A as Agent
    participant L as Lanrith
    NAS->>FR: MAC authentication
    FR->>AAA: Proxy validated request
    AAA-->>FR: Accept with or without VLAN
    alt Fixed network or permitted NAS default
        FR-->>NAS: Accept without VLAN override after checks
    else Approved dynamic assignment
        FR-->>NAS: Accept with validated VLAN
    end
    NAS->>FR: Accounting Start
    FR-->>A: Local accounting and admission record
    A->>Dir: Read devices and direct groups
    Dir-->>A: Complete policy revision
    A->>L: Verify actual network, attachment and IP ownership
    alt Evidence agrees and grant is valid
        A->>L: Publish bounded permission for this episode
        L-->>A: Committed generation and readback
    else Missing or ambiguous evidence
        A->>A: Explain missing prerequisite
    end
    NAS->>FR: Stop
    FR-->>A: Verified retirement
    A->>L: Withdraw dependent permissions first
    A->>L: Retire only proven orphaned agent flows
```

## 4. Directory policy

### Group format

Map one administrator-controlled LDAP attribute to a UTF-8 JSON document.
Directory groups must use schema version 3 for the first release. This
compatibility requirement leaves internal representations and session feed
versions independent. This example grants the camera group three independent
permissions.

```json
{
  "schema_version": 3,
  "rules": [
    {
      "id": "home-viewers",
      "direction": "to_device",
      "peer": {"network": "home"},
      "protocol": "tcp",
      "ports": [443, {"from": 8000, "to": 8010}],
      "reason": "Home viewers can reach the camera"
    },
    {
      "id": "updates",
      "direction": "from_device",
      "peer": {"internet": true},
      "protocol": "tcp",
      "ports": [443],
      "reason": "Download vendor updates"
    },
    {
      "id": "remote-diagnostics",
      "direction": "to_device",
      "peer": {"cidr": "2001:db8:77::/48"},
      "protocol": "icmpv6",
      "types": [128],
      "expires_at": "2026-12-23T10:00:00Z",
      "reason": "Temporary echo requests from the test site"
    }
  ]
}
```

Use a fixture clock of 22 December 2026 at 10:01:01 UTC for these examples.
Addresses are synthetic. The updates rule permits TCP/443 to **all** Internet
destinations. The reason string cannot restrict it to a vendor. The third rule
requires a route to the device, a matching source and no overriding static
refusal. At the expiry instant it stops contributing.

### Validation and meaning

| Field | Required behavior |
| --- | --- |
| `schema_version`, `rules` | Exactly version 3 and an array of additive permissions. An empty list withdraws the group. No action, priority, command, placement or implicit rule. |
| `id` | Stable within the group, unique, 1–64 ASCII letters, digits, dots, underscores or hyphens. Attribute provenance by issuer, group ID, rule ID and revision. |
| `direction` | Exactly `to_device` for peer-initiated or `from_device` for device-initiated. Use two rules for independent initiation both ways. |
| `peer` | Exactly one selector below. No implicit wildcard. Use multiple rules for alternatives. |
| `protocol` | Required. Exactly `tcp`, `udp`, `icmp`, `icmpv6` or `all`. No inferred all-protocol access. |
| `ports` | Required for TCP/UDP and forbidden otherwise. Nonempty array of integer destination ports or inclusive ranges with integer endpoints, all within 1–65535 and `from <= to`. Normalize overlaps. No source-port match or zero wildcard. |
| `types` | Required for ICMP/ICMPv6 and forbidden otherwise. Nonempty array of integer types 0–255 for that protocol. A type covers all valid codes subject to mandatory packet checks. |
| `reason` | Required human description, 1–256 printable characters. Never interpret as code or include unescaped in logs. |
| `expires_at` | Optional valid UTC timestamp in `YYYY-MM-DDTHH:MM:SSZ` form. An expired rule contributes nothing. Omission still requires continuous short leases. Replaying the same rule cannot slide its expiry. |

Reject duplicate JSON keys, unknown fields, missing required fields,
invalid encodings, nulls, mixed selector kinds, implicit wildcards,
incompatible fields and out-of-range numbers. In a complete snapshot,
invalid JSON, multiple policy values or a single malformed rule invalidate
the entire group document. Withdraw its permissions within the [withdrawal
budget W](#configurable-service-objectives). Other valid groups continue.
If the group or scope cannot be identified reliably, reject the source
read under section 7. Report invalid, expired, inactive, statically
covered and statically prohibited permissions separately.

| Peer | Selection |
| --- | --- |
| `{"host":"10.30.0.5"}` | One exact unicast IPv4 or IPv6 address, including routed external hosts. |
| `{"cidr":"10.30.0.0/16"}` | Canonical prefix with host bits zero. Match eligible routed unicast members, including arbitrary large IPv6 prefixes. A /0 explicitly includes internal and external peers of that family. |
| `{"network":"home"}` | Existing named network or VLAN by stable router mapping. Match the peer's actual attachment and valid address space, including routed prefixes. Names resolve exactly, never by partial string or reused VLAN number. |
| `{"internet":true}` | External routed peer across an active verified WAN, in the initiation direction. Exclude local, internal, VPN/site, service, management, reserved translator and hairpin paths. Never implement as a default-route or public-address guess. |

Host and prefix matching uses the real peer after validated alias resolution.
A peer on a private uplink can be external. Do not treat an internal public
IPv6 prefix as Internet. Validate source routing for inbound WAN and actual
egress for outbound WAN. An external host, CIDR or explicit Internet selector
may authorize **new inbound** traffic to an already reachable device. No
inbound path is created by an outbound rule. Warn on Internet ingress, /0
and `all` in preview and audit without a second router-side approval.

Use prefix, interval and attachment matching, with bounded work independent
of subnet cardinality. Never enumerate every host or silently skip IPv6.
An unresolved network name makes only that rule inactive. Keep valid sibling
rules in the same group. An unavailable family, impossible family pairing
or unsupported translation disables only that representation. Withdraw
previous matches within W, or before path reuse if earlier. Re-evaluate on
a verified topology change. Never broaden a selector. Reject ambiguous
address literals, mapped IPv6, scoped literals and non-unicast host selectors.
Exclude special or protected destinations inside broad prefixes per packet.

```json
{
  "schema_version": 3,
  "rules": [
    {
      "id": "maintenance",
      "direction": "from_device",
      "peer": {"host": "10.30.0.5"},
      "protocol": "all",
      "reason": "All permitted routed IP protocols to the test host"
    }
  ]
}
```

`all` covers eligible IP protocols, including those without ports. It never
turns an invalid packet into a valid one, admits a router control message,
or treats unrelated reverse traffic as a reply. For protocols without a
safe reply correlation, authorize only packets explicitly matching the
permitted direction. Reject a backend that silently compiles `all` as TCP/UDP.

## 5. Time and revocation

### Configurable service objectives

Operators can change all four values below within a qualified profile.
The agent validates the combination before enabling enforcement. The RADIUS
interval is a requirement on the accounting source and NAS. Changing a local
setting cannot make them send reports faster.

| Parameter | Default | Measurement |
| --- | --- | --- |
| Directory interval D | 30 s | Start to start, no overlapping reads or catch-up bursts |
| Maximum normal RADIUS interval R | 60 s | Fresh session observations while connected, excluding duplicates and feed heartbeats |
| Evidence lifetime L | 90 s | Hard upper bound from each original trustworthy observation, including transit and processing |
| Withdrawal budget W | 2 s | From receipt of a valid negative event or completion of a verified negative snapshot to cutoff on every dependent path |

Require finite positive values, W shorter than L, and enough space below L
for each normal refresh interval plus worst-case measured source lag,
processing, clock uncertainty and renewal margin. Reject unsafe combinations,
unbounded values and silent provider mismatches. Report a missed refresh
target separately from hard expiry. A late or lost refresh never adds grace.

With healthy sources and load within the qualified profile, allow at most
10 s from poll start to complete verified snapshot and 5 s from the last
verified prerequisite to a working, verified addition. Require D to fit
the profile's worst complete read. A change is visible when a new read of
the configured source must include it. Measure earlier replication or export
delay separately. For a persistent change with all other evidence ready,
use the following upper bounds.

| Change | Start | Required result |
| --- | --- | --- |
| Directory addition | First visibility | Working and verified by D + 10 s + 5 s (45 s by default) |
| Directory withdrawal | First visibility | No dependent acceptance at or after D + 10 s + W (42 s by default) |
| Snapshot withdrawal | Completion of the verified snapshot proving removal | No dependent acceptance at or after W |
| Negative event, including Stop | First receipt on the router of the event that proves valid | No dependent acceptance at or after W |

For a local Stop use the FreeRADIUS receipt, even when the journal reader
is behind. For a remote stream use router ingress. Authentication, queuing,
replay, persistence and commit after receipt all count. Forged events have
no authority. The two local W limits and every hard expiry apply even during
failure or overload. Fence positives if the source cannot prove timely
processing. A partial read proves no removal. Evidence of unknown age
cannot justify a grant. An authenticated Stop that identifies the session
still withdraws it, even if the NAS timestamp is unreliable.

### Computing the deadline

Use trustworthy UTC for source dates and absolute expiry. Convert remaining
time conservatively to a local elapsed clock that includes suspend time.
Round down for timer resolution and subtract measurement uncertainty.
Restrict each contributor to the earliest applicable deadline.

```text
directory_end = observation time of current complete directory snapshot + L
session_end   = min(original time of latest valid accounting event + L, session limit)
address_end   = min(last qualified ownership observation + L, address validity)
attachment_end = min(last verified attachment + L, attachment validity)
required_path_end = min(observation + L, validity) across required path evidence
grant_end     = min(directory_end, session_end, address_end,
                    attachment_end, required_path_end, rule_expiry)
publishable   = current_time < grant_end AND no dependency invalidated
cutoff        = min(grant_end, first applicable negative evidence time + W,
                    dataplane guard expiry, incompatible path or ownership reuse)
```

Omit an optional bound only when it does not apply. Start the directory
clock no later than collection start, accounting for known replica age.
A fresh authoritative read can reconfirm unchanged policy only when
complete. A cache hit cannot.
An independent address refresh cannot extend a RADIUS or directory deadline.
Stop publishing or renewing an invalidated contribution immediately.
Previously published permission must stop before the first packet at or
after cutoff. W cannot extend an earlier deadline. A renewal of the guard
alone cannot renew any evidence. Recompute each overlapping subset separately
and keep it while another valid contributor covers it.

For example, take L = 90 s and measure time from 10:00:00 UTC. The directory
was checked at +0, accounting at +12, address ownership at +20 with lease
end +75, and the rule expires at +80. All other evidence outlasts the lease.
Publication at +25 leaves **at most 50 seconds**. A new directory read at +30
cannot move the +75 boundary. A verified Stop at +40 must end the dependent
permission by +42, even if the connection is busy.

For whole-second NAS timestamps, the compatibility window follows
the repository regression. Let T be the trusted server receipt and A be T
minus validated accounting delay. Accept a timestamp no later than T + 1 s
and within 5 s of A. Use the earlier of that timestamp and A. Include
export delay, reject future local receipts, and never treat router replay
time as event time. Missing timing fields need equivalent conservative
source evidence. Validate provenance and structure before interpreting skew.

### Reconciliation and removal

```mermaid
flowchart TD
    A[Snapshot or event arrives] --> B{Authentic and ordered?}
    B -->|No| C[Reject or resync affected scope]
    B -->|Yes| D[Identify withdrawals and conflicts]
    D --> E[Invalidate old contributions and pending writes]
    E --> F[Recompute surviving grants]
    F --> G{Inputs still current?}
    G -->|No| H[Discard stale additions]
    G -->|Yes| I[Commit bounded generation atomically]
    I --> J{Readback matches?}
    J -->|Yes| K[Report applied revision]
    J -->|No| L[Withdraw uncertain grants and report degraded]
    H --> M[Reconcile from fresh facts]
    L --> M
    C --> M
```

1. Serialize commits by source revision, binding episode, topology generation
   and writer epoch. An event invalidating a dependency immediately fences
   older queued work. Do not let a long LDAP read, capacity error, kernel
   inspection or pending retry delay a known withdrawal past W.
2. Recalculate remaining contributors. Withdraw invalid permissions before
   admitting a replacement owner or reusing a translated address. Update
   all representations together or invalidate their common generation first.
   Preserve continuously justified access during ordinary renewal.
3. Compare all versions and remaining lifetimes at commit. An expired or
   superseded proposal cannot publish. Install a complete bounded generation
   with an atomic swap. Verify installed content and actual deadlines before
   reporting success. Never renew an old proposal while retrying.
4. Record retirement facts before advancing the agent's processing cursor.
   FreeRADIUS can acknowledge accounting independently of this cursor.
   After a lost firewall write acknowledgement query the installed generation
   and reconcile.
   Persist cursor, retired incarnations, replay bounds and generation metadata
   atomically. Do not restore permissions from disk.
5. An independent kernel deadline must enforce L with all agent processes
   stopped. To meet W even during writer failure, require a short dataplane
   validity check renewed only while verified withdrawals are up to date.
   For example, give each independently updated scope a renewable guard
   expiring within W, anchored before reading its pending events. Fence renewal
   on receipt of a withdrawal. A stale writer cannot extend this guard.
   Reserve time for scheduling and timer accuracy. Loss of this guard may
   end dynamic access early. It cannot affect a static decision.

## 6. Enforcement and translation

### Integration with Lanrith

Lanrith must provide a stable extension at the point where an unmatched
routed initiation would otherwise take the default deny. It owns the
integration, independent established-flow behavior, immutable guards and
final fallback. The extension is a no-op when empty, missing or incompatible.
A standalone accept in an unrelated firewall table is insufficient proof of
this ordering. If Lanrith cannot provide the contract, report unsupported
and leave the original forwarding path alone.

The proposed Linux implementation uses a fixed owner-installed program and
bounded timed nftables sets or maps. The writer may change only elements in
its reserved objects. Reserve state identifiers exclusively for dynamic flows.
Keep owner marks, labels, counters, conntrack zones and offload policy intact.
Match wide selectors through intervals and topology references. Check
limits after translation and family expansion. A production implementation
must demonstrate the following invariants.

- Validate the installed program, object types, ownership, hook order and
  topology generation against a trusted owner contract before publishing.
  Never infer authority from whatever happens to be installed. Coordinate
  changes with the owner. A reload must invalidate incompatible generations
  before their first packet, even with the agent stopped.
- Evaluate mandatory guards and ordered static policy on the proper packet
  representation. Preserve Lanrith's original state, direction, logging
  and terminal semantics. Never mark a static flow as agent-dependent
  because the same tuple also matches an upstream rule.
- For a new dynamic flow record original endpoints, initiator, protocol,
  transport identifiers, both attachments, routing domain, authorization
  generation, contributing episodes and any relevant translation identity.
  Correlate reverse packets with that exact flow. A mark by itself is
  insufficient. Require a valid new initiation before reusing retired state.
- Recheck authorization on continuations, replies and related errors **before**
  any stateful shortcut and at the last enforceable point before delivery.
  Preserve TCP initiation checks. Bind UDP replies to the proper tuple,
  ICMP echo to the matching identifier and direction, and related errors to a
  verified quoted flow. Permit required path MTU feedback under owner policy.
  No generic related-flow grant or automatic application helper pinhole.
- For UDP, publish the idle timeout and refresh conditions per profile. A
  reverse datagram on the exact tuple in the same live flow counts as a
  reply. Packet headers cannot distinguish application intent within that
  exchange. After idle expiry, retirement or an episode change, the first
  datagram in either direction needs its own initiation permission.
- Require validated reassembly or equivalent flow association for fragments
  and a bounded, unambiguous IPv6 extension-header parse. Never infer ports
  from a later fragment. Invalid, untracked or unprovable traffic gets no
  dynamic permission. Preserve the original treatment of unrelated packets.
- Hardware and software fast paths must honor the same deadline and ownership
  checks. Keep only agent-dependent traffic off an incompatible fast path
  through the owner integration. Never disable acceleration router-wide.
  Refuse enforcement on paths where qualification cannot prove isolation.

### Address families and existing translations

First-release qualification includes a working positive case and a refused
case for each path below, including hairpin and chained translation. A site
need not enable a translator it does not use. An unqualified enabled path
is a visible capability failure and cannot borrow permission from another
path. Demonstrating only that failure does not qualify a required path.

| Path | Required checks |
| --- | --- |
| Native IPv4 and IPv6 | Validate original device ownership on ingress or final delivery, peer network, family, direction and return correlation. Include global, private and changing delegated prefixes. |
| Existing WAN NAT | Authorize the real internal endpoint and external peer. Track the specific mapping and reverse tuple. Shared public addresses confer no identity. For a dynamic allow on an existing inbound mapping require a matching grant and all static checks. |
| NAT64 | Check the IPv6 client-facing request and return, the decoded IPv4 peer, translator scope and corresponding IPv4 leg. Protect both aliases and real endpoints. |
| NAT46 | Check the IPv4 client-facing request and return, the mapped IPv6 endpoint and the corresponding IPv6 leg. Require a current unambiguous map and return path. |
| Hairpin or multiple translations | Evaluate real endpoints and every relevant representation. Never classify an internal hairpin as Internet. Unsupported or ambiguous chains get no additional access. |

For both `to_device` and `from_device`, match the initiation's real
destination service after translation. With WAN TCP/8443 mapped to a device
on TCP/443, a grant for 443 can match and one for 8443 alone cannot.
Use the destination leg's protocol and ICMP type after verified translation.
Keep each static check on the representation Lanrith normally evaluates.

For each leg preserve the correct address/interface pairing. Never combine an
address on one leg with the interface on another. A static or protected refusal
on any applicable leg is final. Translator pool membership, transit marks and
a reverse route are not permits. Do not assume state identifiers cross a
userspace translator. Require verifiable correlation. Do not map protocol or
ICMP type by number across families. Use the qualified translation semantics
or withhold the unsupported case.

Changes to WAN, routes, delegated prefixes or mapping generations invalidate
dependent matches before reuse. A fresh offline WAN report can coexist with
local grants. An absent or stale WAN report gives no external grants. No
automatic conversion of an unknown alias into a native or Internet peer.
A previously resolved alias may not silently transfer a rule to a different
real endpoint. Publish against the real identity and revalidate changed maps.

### Connection retirement

Removal of permission must stop forwarding independently of cleanup success.
Prefer natural state expiry where safe. If deletion is needed, require the
reserved ownership proof, correct zone, exact flow and episode, and absence
of any independent authorization. Verify each translated leg separately.
A device address, historical classification, generic identity label, owner
mark or translator mark alone is insufficient. Never widen a filter after
failure. Do not race tuple reuse. If the backend cannot delete conditionally
and safely, leave the entry inert and prevent its reuse for authorization.
Apply these same constraints on startup, updates, recovery, shutdown and
uninstall.

## 7. Failure handling

Always preserve the independent Lanrith result. “Withdraw” below applies
only to the named contributions and their dependent flows, within the
earliest applicable cutoff in section 5. A failed refresh cannot extend
evidence or prove removal. Never treat an incomplete read as an empty directory.

| Condition | Required response and recovery |
| --- | --- |
| Disabled or missing agent | No readers or publication by the absent or disabled agent. Start networking normally. Apply section 8 before enabling. |
| Enforce requested at first boot or without synchronized time | Start networking normally. Wait with a reason and bounded retry. Acquire fresh time and evidence before granting. |
| Directory timeout, bad certificate, truncated page or provider outage | Do not refresh from the failed read. Existing grants may last only to their original limits. Process independent negative events. Recover on a fresh complete read. |
| Verified empty snapshot, deleted group, membership removal, inactive account | Withdraw affected contributions within W. Process removals even if another group is malformed or additions exceed capacity. |
| Invalid policy value on an identifiable group in a complete snapshot | Withdraw that group's grants, identify the failing field or parse error and keep other valid groups. Never silently discard just the invalid restriction on a rule. |
| Upstream assignment conflicts with a declared fixed network or fails dynamic placement checks | Return Access-Reject, clear the matching cache entry and do not apply the upstream reject action. An unrelated existing session is unaffected. |
| Verified upstream rejection | Clear the matching outage cache entry. FreeRADIUS applies the configured reject action. A local acceptance cannot create, inherit or renew the device's grants. |
| Proxy or upstream unavailable | Preserve existing forwarding. A running proxy may use only the configured wired outage cache. If the proxy is down, NAS behavior governs new admissions. Never synthesize session evidence. |
| Accounting journal or optional feed interrupted | Stop renewing from stale events. Let the section 5 guard expire if timely processing is uncertain. Resume only with proven continuity or resynchronization. |
| Forged, malformed or discontinuous event | Reject before trusting content or advancing its cursor. Invalidate uncertain scope on a proven gap and request authenticated resync. An unauthenticated message cannot act as a Stop. |
| Valid source with excessive timestamp skew | Withhold affected Start or interim, honor an identifiable Stop, advance past a structurally valid record and continue unrelated sessions. Require fresh coherent evidence to recover. |
| Duplicate owner, roaming overlap, changed MAC or ambiguous subject | Withdraw affected episodes. Do not select the newest claimant by arrival order. Rebind after unique evidence. No address-wide block. |
| Missing address, wrong VLAN, interface recreation or ownership change | Retire old episode before replacement, including old replies. Verify link incarnation even if the name or index is reused. |
| WAN loss, delegated subnet shrink or translator restart | Invalidate dependent representations. Recheck current routes, address ownership and maps. Do not interrupt independent local grants. |
| Clock regression, synchronization loss or suspend | Prevent renewals and invalidate unsafe grants. Expire through suspend or invalidate before first resumed traffic. Re-establish trusted time and obtain fresh evidence. |
| Static reload, program drift, second writer or generation mismatch | Disable affected publication and invalidate old generations through the owner contract. Never repair foreign objects. Reinspect before rejoining. |
| Failed apply, timeout, lost receipt or mismatched readback | Treat outcome as unknown until verified. Do not replay stale additions. Fence uncertain positives, retry from fresh inputs and report actual verification state. |
| Disk full, corrupt checkpoint, failed cursor persistence or rollback | Stop positives for affected scope. Do not silently reset history. Restore from trustworthy state or explicit controlled rebootstrap with a fresh epoch. |
| Overload, oversized source, set exhaustion or blocked diagnostics | Bound work. Reject excess updates as units, prioritize removals, drop diagnostic work first, never evict foreign state. Keep valid independent grants within their own deadlines. |
| Crash, forced kill, failed cleanup, upgrade or uninstall | Dataplane limits still apply. On controlled stop invalidate positives first and verify. No reboot, global cleanup or router-wide drop needed for recovery. |

## 8. Operations and diagnostics

### Lifecycle and authority

These modes govern only the agent. FreeRADIUS and the network's built-in
services operate independently in every mode.

- **Disabled** is the installation default. No agent readers or live
  permission writes. When leaving enforce for disabled or shadow, stop
  renewals, withdraw and verify removal of all agent permissions before
  reporting the new mode. Report an unverified transition if proof fails.
- **Shadow** runs evidence, policy and comparison logic with a read-only
  firewall interface. Show predicted gains, static overlaps, blocked subsets,
  expiry and risks. No changes to forwarding, connection state or authoritative
  replay history, including on startup and shutdown.
- **Enforce** begins with no positive permissions. Validate owner integration,
  exclusive writer, clock, provider identities, state and readiness. Admit
  individually verified scopes. Report waiting, healthy, degraded and
  unverified distinctly. Healthy with zero eligible devices is valid.
- **Emergency disable** is local and works with upstream unavailable and a
  dead helper. Invalidate only this component's active generation, prevent
  automatic reopening, inspect actual state and verify independent traffic.
  The disable persists across restart, upgrade and rollback. Explicit
  re-enable requires fresh evidence. Recovery cannot grant access.

Use separate unprivileged network readers, restricted evidence access and
one minimal privileged local writer. Authenticate local peers and isolate
credentials, configuration and state from readers that do not need them.
The writer validates typed input and authority independently. No caller
supplies shell fragments, nftables expressions, arbitrary paths, object names
or runtime mode. Keep debug and status interfaces read-only. Rotate trust
and credentials without plaintext fallback. Bound credentials and private
history to the intended service identities.

### Operator questions

| Question | Required observation |
| --- | --- |
| How did the device join? | NAS scope, upstream result, applicable reject action, final response, admission source and why any cache hit qualified. Show placement mode, configured expectation, supplied VLAN, whether it was stripped, returned assignment, verified network and grant eligibility. Distinguish a rejection before admission from a placement conflict observed afterwards. |
| Is it safe to enable? | Offline schema validation and a shadow diff for the selected router revision. Highlight new WAN ingress, broad selectors, unsupported paths, static exceptions and missing evidence. |
| Why can this packet pass? | Explain the original tuple, direction, static decision or fallback, real peer and translations, contributing groups and rules, binding episode and limiting deadline. Distinguish predicted from observed behavior. |
| Why did this device lose access? | Last successful reads and ages, last invalidation time and reason, unresolved conflicts, remaining contributors and next retry. Include no-grant cases. |
| What is installed? | Desired, submitted, acknowledged and independently inspected generations, observation time, verification outcome, expiring entries and any partial coverage. Unknown is distinct from absent. |
| Is failure contained? | Independent forwarding canaries, agent resource use, update and withdrawal latency, provider freshness, queue depth, failure counts, clock state, orphaned flow count and retry state. |

Provide a local offline checker, live status, per-flow explanation, audit trail
and machine-readable health. Normal logs contain bounded reason codes, counts,
opaque correlation IDs and durations. No passwords, tokens, directory dumps,
raw accounting payloads, private endpoints or unbounded upstream errors.
Restrict detailed identity and tuple views to authorized local operators.
Use bounded retention, pagination pinned to a revision and explicit truncation.
A stale observation must carry its age. A compiled rule, an installed element
and a packet match are three different observations. Status requests cannot
renew leases, consume the writer lock indefinitely or change a decision.

### Resource envelope

Qualify capacity separately for each supported router model. Before testing,
record its minimum hardware configuration, image, offload settings, offered
traffic and packet mix, flow and update rates, and the limits below. Lock
the profile for the full run. A change requires a new qualification run.
Publish passing profiles and refusal reasons with the release.

| Limits to specify per model | Example profile |
| --- | --- |
| Directory devices, groups, concurrent sessions | 4,096 devices, 8,192 groups, 4,096 sessions |
| Logical contributions before path expansion | 16,384 distinct combinations of device episode, group and rule |
| UTF-8 policy bytes, rules per group, port entries per rule before normalization | 16 KiB, 64 rules, 64 entries |
| Complete normalized directory snapshot | 16 MiB using the profile's documented encoding |

Set separate bounds for expanded objects, connection state, memory, workers,
durable storage, socket buffers, logs, retries and processing time. Include
the measurement method, warm-up, steady-state ceilings and recovery times. Use one
consistent dataset within all limits, then vary one limit at a time. The
example capacities may vary by model. The performance limits in T11 apply
to every model.

Never substitute a broader rule or install an arbitrary prefix of an oversized
proposal. Reserve capacity for negative events. Use bounded backoff with
jitter during outages. Rate-limit noisy sources independently. Prevent state
created by dynamic flows from exhausting capacity needed for ordinary flows.
If the platform cannot isolate resources sufficiently, qualify a lower
capacity from the start of a new run or withhold enforcement on that platform.

## 9. Acceptance criteria

Each row is mandatory for the first release. Pass a row only when every
applicable assertion in its linked procedures passes. Run negative cases
with simultaneous permitted control traffic.
A single observed violation of a static decision or unauthorized dynamic
acceptance fails the release regardless of average throughput.

| ID | Pass condition | Tests |
| --- | --- | --- |
| AC01 | With an empty ordered access list and default deny, one upstream group change enables precisely the requested routed flow without changing owner configuration or rebooting. | [T01](#t01-differential-forwarding), [T03](#t03-directory-integration) |
| AC02 | Static allows, ordered refusals, protected paths and explicit catch-all denies retain their exact behavior before, during and after every transition. | [T01](#t01-differential-forwarding), [T02](#t02-compiler-and-packet-properties), [T07](#t07-real-translation-and-routing) |
| AC03 | No unrelated connection loss, foreign state deletion, router startup dependency or unexplained packet loss during enrollment, churn, failure, recovery or removal. | [T01](#t01-differential-forwarding), [T08](#t08-fault-injection-and-lifecycle), [T09](#t09-connection-ownership), [T11](#t11-capacity-and-endurance) |
| AC04 | Each supported directory supplies active devices and direct memberships. Renames preserve identity, indirect memberships give no access, and a verified removal withdraws only dependent contributions. | [T03](#t03-directory-integration), [T05](#t05-time-concurrency-and-expiry) |
| AC05 | Local accounting, actual NAS and independent ownership data produce unique bindings without a remote feed. Acceptance alone, replay, conflicts and stale evidence cannot. | [T04](#t04-accounting-and-binding), [T05](#t05-time-concurrency-and-expiry), [T12](#t12-local-radius-and-network-access) |
| AC06 | Host, arbitrary CIDR, whole VLAN and Internet peers work in both directions. Either endpoint's valid grant suffices. Removing one contributor preserves exactly the surviving subset. Without a qualifying endpoint there is no additional access. | [T01](#t01-differential-forwarding), [T02](#t02-compiler-and-packet-properties), [T06](#t06-protocol-behavior), [T07](#t07-real-translation-and-routing) |
| AC07 | TCP/UDP ports and ranges, both ICMP families and explicit all-protocol grants match exactly. No reverse initiation through a reply exception. | [T02](#t02-compiler-and-packet-properties), [T06](#t06-protocol-behavior) |
| AC08 | Direct Internet ingress works only with a matching external grant or independent static access. No new route, listener or NAT mapping configuration appears. | [T02](#t02-compiler-and-packet-properties), [T07](#t07-real-translation-and-routing) |
| AC09 | Every path in section 6, including hairpin and chained translation, delivers authorized requests and replies, matches the real service and preserves identity and static protection on every leg. | [T06](#t06-protocol-behavior), [T07](#t07-real-translation-and-routing) |
| AC10 | Reject unsafe timer combinations. Meet section 5 at default and non-default settings for new and established flows. Default maxima are 45 s to add and 42 s to withdraw from directory visibility, 2 s for local withdrawal and 90 s from each original observation, subject to earlier limits. | [T03](#t03-directory-integration), [T05](#t05-time-concurrency-and-expiry), [T08](#t08-fault-injection-and-lifecycle), [T11](#t11-capacity-and-endurance) |
| AC11 | Commit races, crashes and rollback never resurrect a retired episode or expose a partial, broader or expired permission. | [T05](#t05-time-concurrency-and-expiry), [T07](#t07-real-translation-and-routing), [T08](#t08-fault-injection-and-lifecycle) |
| AC12 | Recovery and cleanup touch only proven agent-owned state. A cleanup error neither restores access nor widens the attempted deletion. | [T09](#t09-connection-ownership) |
| AC13 | Leaving enforce withdraws permissions before reporting success. Disabled mode, offline checks and shadow runs leave forwarding, configuration and authoritative replay history untouched. Diagnostics answer each section 8 question and never report unverified installation as success. | [T08](#t08-fault-injection-and-lifecycle), [T10](#t10-diagnostics-and-privileges) |
| AC14 | Invalid credentials, forged inputs, parser limits, excessive load and diagnostic failures are isolated and auditable. Normal logs contain no secrets. | [T03](#t03-directory-integration), [T04](#t04-accounting-and-binding), [T10](#t10-diagnostics-and-privileges), [T11](#t11-capacity-and-endurance) |
| AC15 | Clean install, explicit migration, upgrade, rollback, emergency disable and uninstall preserve owner networking and admission settings. No old grant returns, and emergency disable persists until explicit re-enable. | [T08](#t08-fault-injection-and-lifecycle), [T09](#t09-connection-ownership) |
| AC16 | FreeRADIUS queries remote RADIUS once per valid logical MAC request within the NAS retry budget, independently of the policy directory. Every wired and wireless scope follows the [placement table](#fixed-and-dynamic-placement). Fixed scopes never send VLAN overrides. Only a verified upstream rejection invokes the configured reject action. Reject by default or admit locally. Record both decisions. | [T12](#t12-local-radius-and-network-access) |
| AC17 | Every admission preserves the actual network's ordinary access, including DHCP, DNS and NTP where enabled and permitted. Local and cached sessions cannot create, inherit or renew grants even for an active group member. They may still match another device's peer selector. | [T01](#t01-differential-forwarding), [T12](#t12-local-radius-and-network-access) |
| AC18 | Only a timeout with the opt-in cache enabled can reuse an exact wired admission before the earlier of 300 s from acceptance or the upstream session limit. Require an unchanged verified fixed port network or the same approved dynamic assignment. No hit, retry or invalid input creates or extends upstream evidence. | [T12](#t12-local-radius-and-network-access) |
| AC19 | Each advertised router profile passes all three paired trials with at most 2% throughput reduction and 1 ms added p99 latency for unrelated traffic per pair. The soak stays within declared limits. Overload never broadens access or delays a required withdrawal. | [T11](#t11-capacity-and-endurance) |

## 10. Test plan

### Test harness and oracle

Use synthetic identities, secrets and isolated networks. Never run a destructive
test against a working router. Use disposable network namespaces or VMs with
private conntrack state for kernel tests, then a lab router with the intended
image, NAS, provider builds, interfaces and offload settings. Lab tests must
exercise the real policy path end to end.

| Fixture | Role |
| --- | --- |
| Camera and spare on `devices` VLAN 20 | Enrolled dual-stack devices with independent sessions. Give the camera two privacy addresses. |
| H, X and M on `home` VLAN 10 | Ordinary peers. T01 adds the block for X and static permission for M. |
| U and V on separate routed networks | Unenrolled clients with independent long-lived connections and a refused test flow |
| External peer and internal service | A peer across the WAN and an internal service using a globally routed prefix |
| Router and translators | Protected local endpoint, DHCP, changing WAN, existing NAT, NAT64 and NAT46, separate management connection |

1. Record a baseline with the extension disabled **for each owner policy
   and topology under test**. Capture configuration digests, rule order,
   routes, interface state, listeners, relevant foreign connection entries,
   return paths and actual delivered traffic. Separate
   naturally changing counters and timers from configuration changes.
2. Repeat with empty enforce and shadow modes and then each policy transition.
   Run numbered UDP probes and fresh TCP attempts on permitted and refused
   paths. Keep TCP transfers active on allowed paths through each change.
   Include DNS, DHCP renewal, IPv6 discovery, time sync and management.
3. Compute expected decisions independently from sections 2–7 and the
   recorded input timeline. Do not reuse the compiler, installed elements
   or agent explanations as the oracle. Compare at each hop and destination.
   Use matched captures, sequence numbers, connection IDs and monotonic
   event times. Prove the positive control and return route before accepting
   an expected denial. A timeout alone is inconclusive.
4. Require delivery in each permitted direction, including authorized
   replies. Fail on a forbidden delivery, unrelated reset or state change,
   or packet loss attributable to the agent. Check cutoff at the final
   enforcement point, accounting for packets in flight. Isolate background loss
   and repeat inconclusive runs. Unresolved loss or timing uncertainty cannot
   pass. A proven violation fails even if a rerun passes.
5. Record the expected result, observed result, timing and evidence for each
   case. Include section 11 regressions in the named tests. A missing or
   skipped required case blocks sign-off. Mark optional cases inapplicable
   only when the candidate does not offer the feature.

### Required procedures

#### T01 Differential forwarding

1. Start with an empty ordered access list and default deny. Keep permitted
   control traffic on an independent service path. Verify H cannot reach
   either camera on TCP/443. Add only the first camera to a group allowing
   `home` to reach it on TCP/443. H, X and M now reach that camera on 443
   only. TCP/444, H to the spare and a new reverse connection still fail.
   Confirm the owner configuration and boot ID match the baseline.
2. Add a deny for X and an allow for M on that same service. X now fails.
   Withdraw the camera's membership during live transfers. H stops by the
   section 5 cutoff and M continues without a reset. Restore the grant and
   verify H can reconnect. Add an ordered catch-all deny last. New attempts
   from H fail until the catch-all is replaced by default deny. M continues
   and X remains blocked.
3. In a separate run match **the same H to camera tuple** with both an allow
   and a deny. Test both orders on fresh connections. The first rule wins
   in each order. Check explicit rejection of a reply, later guards, logs
   and rate limits against the corresponding baseline.
4. During a dynamic transfer, add static coverage and remove the grant.
   A rule covering the live flow preserves it. Repeat with only a new-SYN
   allow and verify the old flow stops while a new handshake succeeds.
   Remove static coverage from an independent flow and compare its survival
   with the identical owner transition with the extension disabled.

#### T02 Compiler and packet properties

Generate combinations of endpoint eligibility, protocols and owner decisions.
For each selector and family, test each initiation direction, a match and
an adjacent miss against the independent model. Include an unenrolled pair.
For two enrolled endpoints on different routed networks, give A a
`from_device` grant to B on TCP/443–444 and B a `to_device` grant from A
on TCP/443. Test each grant alone, both together, group reordering and
duplication. Remove A's contribution first. Only TCP/443 survives, even
if A's account is disabled and it remains an ordinary peer.
Remove B's contribution and verify neither port survives. Repeat in reverse
removal order, including unequal expiry times and established flows.

Accept ports 1 and 65535, reject 0 and 65536 in policy, and test range
endpoints, overlaps and adjacent misses. Cover both /0 families, /31, /32,
/64, /127, /128 and a VLAN larger than 256 hosts. Check that large prefixes
use bounded space and exclude protected members. Reject bad encodings,
duplicate or unknown keys, nulls, unsupported versions, invalid numbers,
selectors, timestamps and incompatible fields. Fuzz parsing, framing and
expansion with bounded memory and reproducible seeds.

#### T03 Directory integration

Run T01 step 1 through Authentik, Microsoft AD and Samba AD separately
using the shipped mapping, schema check and a scoped read identity. Include
two eligible devices, a human and multiple groups. Exercise each allowed
transport, single-page, multipage and unpaged searches. Renames preserve
identity. A recreated object, human, nested cycle or inherited policy gains
nothing from the old or indirect membership.

Start with working grants. In separate runs remove a member, disable an
account, duplicate a device key, remove a policy attribute, empty the rules
and delete a group. Verify each dependent withdrawal and keep an unrelated
device working. A verified empty scope withdraws all its grants.

In a group with two working rules, change one selector to an unresolved
network. Only that rule becomes inactive. Restore the mapping and verify
recovery. Then test invalid JSON, multiple policy values, an old schema
and one malformed rule beside a valid one. Each invalidates the whole
group within W. An independent valid group continues in every case.

Interrupt pages, repeat a cookie, truncate member ranges, lose required
backlinks or ACL visibility, and edit during a read. Fail TLS name and trust
checks and rotate credentials. No incomplete read adds, renews or proves
deletion. After a verified removal switch to a stale replica and verify no
resurrection. Recover on a complete current read. Record edit, visibility,
read completion, forwarding change and readback times separately for T05.

#### T04 Accounting and binding

Compare the authenticated local journal with a live NAS, without a remote
feed. Repeat for any supported remote adapter. Reject two authorities for
one scope. Prove a grant after a correlated Start and exact ownership check.
An acceptance alone, missing Start, duplicate or out-of-order interim cannot
create or extend access. A valid advancing interim can renew only its own
evidence. A late Stop retires its exact incarnation even with a bad clock.
Replay the original Start and reuse a stopped session ID on the same NAS
both before and after a NAS restart. Only a distinct verified incarnation
may qualify. A delayed event for the old session cannot renew or retire
the new one.

Repeat the same-NAS reuse case with M reaching the camera's IPv4 address
through NAT64. Give M an independent static allow on TCP/443. Let H reach
the same service through NAT64 only by the camera's grant. Keep both
transfers active and attempt fresh connections while the NAS reports a
Stop followed by a Start with the same session ID, MAC and IP. Keep the
data path up so the accounting conflict is the only change.

Compare M's existing transfer and new connections with the disabled
baseline on both translation legs, including replies. Neither may be
interrupted by the conflict. H must lose access in both directions by the
section 5 withdrawal deadline. Replayed or ambiguous records must not
restore it. After a distinct session and current address ownership are
verified, H can open a new connection without reviving the old flow.

Inject wrong client credentials, a forged Stop, journal rotation, a gap,
changed data at the same cursor, disconnect and reconnect. Ignore forged
claims. Invalidate the affected scope on proven discontinuity until resync.
Follow a skewed interim with a valid event for another session. Verify
cursor progress and the second session's grant without renewing the first.

Test a cloned MAC on two NASes, wrong VLAN or parent, two claimants for an
IP, expired DHCP lease, reassignment during collection and stale neighbours.
No disputed episode qualifies. Check source and delivery identity on the
wire. Test an idle device, static address proof, a delegated prefix alone
and IPv6 privacy rotation. Removing one address stops only its flows.
Reassign it and verify neither the old permission nor replies transfer.

#### T05 Time, concurrency and expiry

1. Vary D, R, L and W. Reject zero, negative or unbounded values, W ≥ L,
   overlapping reads, insufficient renewal margin and a NAS slower than R.
   On a healthy profile make an addition and a removal visible just after
   separate poll starts. Check every bound in section 5 at defaults and
   recalculate with a qualified non-default profile.
2. With a simulated clock test one tick before, exactly at and after each
   cutoff. In the worked example first omit the Stop and verify expiry at
   +75 s. Repeat with the Stop at +40 s for cutoff by +42 s, then at +74 s
   for cutoff by +75 s. Keep other dependencies and the guard current.
   Early loss during healthy renewal fails. No late callback permits grace.
3. Repeat on the kernel with instrumented clocks and busy TCP and UDP in
   both directions. Measure the last acceptance at the final enforcement
   point. Delay journal consumption, freeze the writer before commit and
   inject a Stop. Hold past W, then resume. Neither the delay nor the stale
   proposal may extend the cutoff or reopen access. Repeat with all agent
   processes stopped and check independent traffic throughout. Also drop
   all renewals without a negative event and inspect the installed evidence
   deadlines independently of an earlier guard expiry.
4. With zero accounting delay accept a NAS lead of 1 s without extending
   lifetime and withhold at 2 s. With a 10 s delay test offsets of ±5 s
   from A (accepted) and ±6 s (withheld) independently of the lead limit.
   Exercise prolonged skew, future receipt, rollback, startup before time
   sync and suspend across expiry. Require fresh proof before recovery.

#### T06 Protocol behavior

Exercise each case with offload enabled and disabled. Compare permitted
traffic and adjacent misses under `all`, no grant and each applicable narrow
grant. Test reverse initiation separately with no reverse grant.

| Traffic | Expected result with matching authorization and no static veto |
| --- | --- |
| TCP and UDP | Deliver valid initiations and correlated replies. No midstream TCP start or UDP reply on another tuple. Repeat the reverse UDP packet on the same tuple before and after the declared idle timeout. Only the live exchange admits a reply. |
| ICMPv4 and ICMPv6 | Match selected types, valid codes and echo identifiers. Reject an unrelated reply or error. Deliver permitted path MTU feedback quoting the live flow. Repeat after retirement. |
| SCTP and a portless protocol | Prove forward delivery under `all`. No automatic reverse permission without proven correlation. |
| Fragments and IPv6 extension headers | Deliver valid, unambiguous traffic with verified association. No inferred ports from later fragments, truncated headers or ambiguous chains. |
| Interface mismatch | The same peer address on the wrong attachment cannot use a named network grant. |

#### T07 Real translation and routing

Use real translators. Prove the return route and capture each decision
point and destination. Run the T01 and T05 forwarding cases on both native
families, WAN NAT, NAT64, NAT46, a hairpin and a chain of translations.
Use distinct tuples for ordinary runs. In a separate namespace deliberately
seed a retained ICMP identifier and mark. Neither may confer permission.

- Map WAN TCP/8443 to the camera's TCP/443 in the owner fixture. Test grants
  for 8443 and 443 separately. Only 443 matches. Repeat with a static refusal
  on each leg separately. Each veto wins. Verify translated ICMP types in
  both families and correlated errors.
- Try a protected host through an alias, a shared NAT source, alias reuse
  and remapping mid-flow. No other endpoint inherits the old permission.
  Ambiguous translation fails without affecting a permitted native control.
- Prove routed IPv6 ingress with host, CIDR and Internet grants separately.
  Outbound-only grants allow replies but no new inbound flow. Verify an
  internal global prefix, a VPN and a hairpin never match Internet. Include
  a verified private uplink that does match. An unrouted device stays
  unreachable. Compare routes, listeners and NAT configuration with baseline.
- Change WAN, shrink a delegated prefix, then test offline, stale and absent
  WAN evidence separately. Only dependent matches disappear. Restore the
  path and require fresh evidence before any new dynamic acceptance.

#### T08 Fault injection and lifecycle

Use section 7 as the expected response and recovery table. Exercise the
installed service as well as its components. Inspect the packet path
throughout, including the first packet after reboot or resume.

1. Clean install with no providers or synchronized clock. Verify disabled
   by default and ordinary networking available. Request enforce, restore
   prerequisites individually and prove that no scope opens prematurely.
   Test healthy with zero eligible devices and after the first valid grant.
2. Kill, pause or restart each agent process before and after persistence,
   invalidation, commit, readback and acknowledgement. Inject disk full,
   corrupt state, failed cursor save, competing writer, lost receipt, partial
   kernel failure, broken credentials and full provider outage. Verify
   cutoffs, stale write rejection and inspected state before reporting success.
3. Reload policy, recreate an interface with reused identifiers and change
   the integration generation while the writer is stopped. No incompatible
   grant may pass the first packet. Reject an unsupported image pair.
4. Migrate a legacy fixture with an ignored group and an implicit restriction.
   Verify the preview identifies new reachability. No old schema or ignored
   group becomes active automatically. Verify explicit migration without
   automatic owner edits. Upgrade and roll back under traffic, including a
   retired session and deleted group. Neither may return.
5. From enforce switch separately to disabled and shadow. Check successful
   removal and failed verification. Emergency-disable with the helper dead,
   then restart, upgrade and roll back. The disable must persist. Explicitly
   re-enable with stale then fresh evidence. Only the latter can grant.
   Uninstall under load and verify independent traffic and settings survive.

#### T09 Connection ownership

In a dedicated namespace seed static, owner, translator-only, agent,
unmarked and differently zoned connections. Reuse the
same address in both directions. Test one static flow and one dynamic flow to
different ports on the same device. Withdraw, retire the address, restart,
recover, stop and uninstall. Use the production conntrack interface to
prove that all independent entries survive. For each retired dynamic entry,
prove removal or show it is inert on every leg. Force deletion failure
where cleanup is implemented. Reuse a tuple across episodes. A broader
second deletion, inherited permission or static reset fails the test.

#### T10 Diagnostics and privileges

Compare forwarding, configuration and authoritative history before, during
and after disabled operation, offline checks, shadow runs and concurrent
status requests. Allow normal reader traffic and passive counter changes.
Verify no permission changes, renewals or cursor movement caused by these
operations. Reject the wrong local UID, unauthorized remote source, unsafe
state path, mutation through a read-only request and stale generation.

Answer each section 8 operator question against a known fixture. Check
that shadow predictions match the later enforce run. Test broad selectors,
WAN ingress, missing evidence, no grants and overlapping contributors.
An installed grant with no packet evidence must never appear as a match.
Break readback, then require an unverified result, distinct from verified
absence. Block the consumer, exhaust a page and change revisions mid-read.
Require bounded output, explicit truncation and a restart or consistent
snapshot across pages. Check withdrawals still meet W. Seed credentials
and private tuples. No output may reveal secrets, and only authorized
detailed views may reveal private tuples.

#### T11 Capacity and endurance

For each model use the minimum hardware and fixed profile from section 8.
Run three pairs, each with 30 measured minutes disabled and 30 in enforce
after equal warm-up. Replay the same traffic, updates and session timeline
in each half. Compare only the unrelated traffic common to both. Measure
delivered payload bits per second over each full interval and the nearest-rank
99th percentile of per-packet forwarding time using the same clock and
capture points. Require a positive baseline and complete samples.

Both inequalities must hold **in every pair**, using unrounded values.

```text
throughput_enforce >= 0.98 * throughput_disabled
p99_enforce        <= p99_disabled + 1 ms
```

Run a 24-hour enforce soak with rule and session churn, source failure
and recovery. Record resource use, conntrack occupancy, losses, latency,
throughput and worst withdrawal time. After warm-up stay within the declared
ceilings and verify queues and transient state drain within the profile's
recovery bounds. Fail for missed hard deadlines, unrelated loss, resets,
wrong verdicts or exhaustion of resources reserved for ordinary traffic.

Separately test each maximum and one unit over, a slow small update and a
maximum payload under CPU contention. A valid maximum must work at target
load. At overflow reject the excess unit, report the limit and install no
partial additions. Include a verified withdrawal in an otherwise oversized
set of additions and saturate the queue. Verify cutoff within W and no
eviction of unrelated state. An oversized incomplete read cannot itself
prove removal.

#### T12 Local RADIUS and network access

Run the installed FreeRADIUS configuration against a real test upstream
and wired and wireless NASes, without a remote accounting API. Exercise
fixed and dynamic placement on both media. Include two SSIDs on one AP,
two ports on one switch and a deployment using both modes concurrently.
Reject conflicting scopes, unresolved configured networks and incompatible
overrides at configuration time. Check the preview identifies placement,
the reject action and ordinary access for disabled accounts on each scope.

Run each applicable case with both reject actions, first with the agent
stopped, then enforcing. Reset sessions before each run. Seed warm cache
entries only for eligible wired cases. Compare both RADIUS exchanges
including tunnel attributes, upstream request counts, actual attachment,
accounting and delivered traffic. Admission and ordinary access must agree
across agent modes. Measure each response from the first valid
request against the configured NAS retry budget. Check explanations and
additional grants only in the enforcing run when the agent is available.

| Stimulus | Expected result |
| --- | --- |
| Fixed scope declared on `devices`. Upstream accepts without an assignment, then with the `devices` VLAN. | Both NAS responses are Access-Accept without VLAN attributes. Confirm traffic on `devices`. Verify a grant with a correlated upstream session, matching network, active membership and proven address. |
| Same fixed scope, upstream accepts with the `home` VLAN | NAS receives Access-Reject even with `accept_local` and a warm cache. No local admission or new grant. Verify cache invalidation. |
| The fixed scope's declared network ceases to resolve | Reject new admissions until the mapping recovers. Never treat the scope as having no expectation. |
| Fixed scope without a declared network. Upstream accepts without an assignment, then with the `home` VLAN while the attachment uses `devices`. | Accept both without VLAN attributes. Report the stripped assignment in the second case. Verify eligibility and peer matching on the observed `devices` network only. |
| Dynamic scope, upstream accepts with one approved assignment, then with a disallowed VLAN | Return the approved VLAN and verify delivery on that network. Reject the disallowed assignment without local or cached admission. |
| Dynamic scope, upstream accepts without tunnel attributes | Reject by default. With explicit permission for NAS placement on omission, accept without a VLAN override. Verify actual placement before granting. A later timeout cannot reuse this admission. |
| Omit the attachment identifier when one authenticated NAS serves scopes with different policies | Without other trusted evidence resolving the scope, refuse admission. Never select the more permissive policy or send an upstream request. |
| Valid upstream acceptance for a device absent from the policy directory | Admission and ordinary access match an enrolled device on the same network. No grant of its own. Add the active identity and matching group while the upstream session remains proven. Verify the new grant without a new login. |
| After acceptance, actual placement differs from a fixed expectation or returned dynamic assignment | Report the mismatch. Preserve ordinary access on the actual network. Withhold or withdraw the session's grants within W. No automatic reassignment. |
| Accounting omits placement | Without independent proof, preserve ordinary access and withhold grants. Supply trusted evidence of the actual attachment and network and verify an otherwise eligible session can qualify. |
| Verified upstream Access-Reject for an unknown device, a disabled account and an active group member. Omit the reject action, then set it to `reject`. | In each case the NAS receives Access-Reject. No new admission or grant. Clear a warm cache entry and verify the next timeout misses. |
| Repeat the same rejections with `accept_local` | Record upstream Access-Reject and final Access-Accept with source `local_default`. No copied rejection attributes. Fixed scopes keep their respective SSID or port networks without overrides. Test both local placement choices on dynamic scopes. Clear a warm cache entry and verify the next timeout misses. |
| Send identical verified rejections to two NAS scopes with opposite actions. Vary the reply text, then make the selected local network unavailable. | Each scope follows its configured action regardless of reply text. When the selected network becomes unavailable, the local acceptance also becomes a rejection. No retry, cache hit or new grant. |
| Admit an active group member locally on the same VLAN as a positive upstream control | Check both directions with otherwise unmatched traffic. The control's own grants work. The local session contributes zero installed permissions even after group edits and advancing accounting updates. Ordinary traffic continues. |
| Upstream and local admissions on each test network, plus cache hits on eligible wired ports | Acquire and renew DHCP, resolve DNS and query NTP where enabled and permitted. Disabled listeners and owner blocks remain effective. Verify static allows and denials. With the camera's grant active, only the selected peer network gains extra camera access. |
| Duplicate request while pending and after completion, then a late upstream response | One upstream transaction, one decision and no duplicate session, change of placement or extended cache deadline. |
| Untrusted NAS, failed integrity check, missing, mismatched or duplicate MAC identity, EAP or CHAP | No upstream transaction or admission. No fallback or new cache entry. |
| Invalid upstream authenticator, malformed reply or unsupported challenge, partial, out-of-range or duplicate VLAN | No admission or fallback from the invalid exchange, even with a warm cache or a fixed scope without an expected network. A verified challenge or invalid assignment also clears the matching cache entry. |
| Upstream unreachable, cache off or cold | No new admission through the proxy. Existing unrelated connections and services continue. |
| Outage after a qualifying wired accept, cache on | Check at reply time. Hit just before 300 s and miss at 300 s. Repeat at an earlier session limit and across the deadline during upstream wait. Cache expiry alone leaves an admitted client connected. |
| Wired timeout on a fixed port, then on a dynamic port | A verified unchanged fixed port gets no override. Missing or stale proof at either check or a port network change yields a miss. A dynamic hit returns exactly the original still-approved VLAN. Neither hit supplies grants. |
| Change a scope from fixed to dynamic and back while another scope stays active | Invalidate the changed scope's cache. Verify subsequent admissions use the new mode. Never reinterpret old replies, move existing clients or transfer grants between networks. The other scope is unaffected. |
| Other port, NAS, MAC, Wi-Fi client, proxy restart, configuration change or previous reject | Cache miss even inside the original window. Confirm a fresh upstream success is needed to repopulate. |
| Replace an upstream session with local or cached admission on the same port, MAC and IP | The old grant and dependent replies end within the section 5 cutoff. Neither a retained nor newly added directory account supplies a grant. Verify peer access through the camera's independent grant. Restore eligibility only after fresh upstream acceptance, correlated accounting and verified ownership. |
| Broken accounting writer, blocked directory, unresponsive agent or failed firewall update | NAS admission logic remains independent. No grants based on missing evidence. Measure response latency against the configured NAS retry budget. |

## 11. Regression history

This table distinguishes runtime changes from test defects. It covers Git
history through `75c7332`, including changes after the initial `821cce8`
checkout. Each row explains what to retest against this design.

| Change | Evidence and required regression |
| --- | --- |
| [#50 · 75c7332](https://github.com/Lanrith/router-policy-agent/commit/75c7332544d9f37254fba8c94e4fd67038e689c3) | Cleanup could affect unrelated connections, including during address retirement. The fix constrained zone and ownership selectors. T09 must additionally preserve independently authorized traffic even at the same IP. The same change handles skewed events without stalling unrelated checkpoint replay. Include a valid event after the skewed one in T04. |
| [#49 · c3ad350](https://github.com/Lanrith/router-policy-agent/commit/c3ad350814e79b88e187c961801f7d0fc1e6317d) | Live WAN state and authenticated IPv6 ownership needed distinct evidence. T04 and T07 distinguish provider prefix from host ownership and stale WAN data from a verified offline WAN. |
| [#48 · 584da4f](https://github.com/Lanrith/router-policy-agent/commit/584da4f7e24b1ccf5f0d26ba41a6c0f4f295778c) | Sender and receiver whole-second timestamps could disagree. T05 accepts the bounded one-tick case without gaining a second of lifetime. |
| [#47 · 827813c](https://github.com/Lanrith/router-policy-agent/commit/827813cd94966d8dcdf65dd671a604dbd1fa9662) and [#29 · b1c8244](https://github.com/Lanrith/router-policy-agent/commit/b1c82449f52b2565301710de9c568e8965be0ec5) | Binding startup and supervised TUN startup both needed to wait for time synchronization. T08 must test the installed service as well as the library and prove the router forwards during the wait. |
| [#41 · 45ecdaf](https://github.com/Lanrith/router-policy-agent/commit/45ecdafa3ae38e085d47fd28e70648bb0aa002ce) | A receipt success test combined artificial delays, 4,096 devices and race instrumentation under contention. T11 isolates payload and delay limits, then checks safe overload without relaxing production deadlines. |
| [#37 · b4c13f6](https://github.com/Lanrith/router-policy-agent/commit/b4c13f64ecd1cb9214d81a67593d49e259cf58fb) and [#36 · 35efacd](https://github.com/Lanrith/router-policy-agent/commit/35efacdc856eeefba585de125959267b325e0ca3) | Schema, search modes, lease scope, checkpoints and real directory updates needed explicit verification. T03 and T04 exercise actual providers and removal after a successful grant. |
| [#18 · 4d117ab](https://github.com/Lanrith/router-policy-agent/commit/4d117ab06cb20a6edd3f12adf40c24e6913f377c) | The TUN integration separated immutable program and expiring set publication. T07 and T08 verify generation drift, stale updates and identity on both sides of a translator. |
| [#7 · e51eddc](https://github.com/Lanrith/router-policy-agent/commit/e51eddc2517ef539c6774940f9149701ee1f31f1) | Retained ICMP state contaminated an ordered NAT46 test. T07 uses unique tuples for ordinary runs, then deliberately seeds the old identifier and mark in a separate namespace. |
| [#5 · d2a664e](https://github.com/Lanrith/router-policy-agent/commit/d2a664e0be82087a7e35046880d9a611579c5e31) | A NAT46 test lacked a translator-pool return route. The packet never reached the intended predicates. T07 proves both directions and records the actual decision point. |

The Lanrith side is equally important. Its [FreeRADIUS configuration
generator](https://github.com/Lanrith/lanrith/blob/e5bc27386bc591b1f1722c666ac4877e9f5338c8/lanrith/radius.py)
proxies MAC authentication, checks a configured admission VLAN and emits local
accounting records. Its [native tests](https://github.com/Lanrith/lanrith/blob/e5bc27386bc591b1f1722c666ac4877e9f5338c8/tests/freeradius_native.py)
exercise rejection, wrong VLAN, challenge, outage scope, cache expiry and
restart. The existing 300-second cache is for a previous successful wired
admission. It does not by itself let an unknown device join. The new local
admission option needs its own tests.

## 12. Migration and release

The [implementation and migration checklist](policy-agent-migration.md)
organizes the work by component and rollout stage.

### Changes from earlier designs

| Earlier assumption | Target |
| --- | --- |
| Owner rules enumerate a directory permission ceiling | Generic extension for otherwise unmatched routed traffic. Every existing explicit decision retains priority. |
| A managed cohort or historical address can gate ordinary forwarding | Evidence scopes positive grants only. No durable negative classification of ordinary traffic. |
| Predeclared managed MACs or a placement group authorize eligibility | Verified upstream acceptance, active directory identity, current session and exact ownership. Placement comes from actual network evidence. |
| A NAS-facing Access-Accept proves upstream acceptance | Distinguish remote acceptance, local admission after remote rejection and wired outage cache hits. Existing sessions without proven admission source cannot supply grants. |
| Exact hosts or bounded IPv4 zone expansion | Host, prefix, network and Internet selectors in both directions and both families. No enumeration of a subnet. |
| Admission, binding and dynamic firewall availability are coupled | Independent local admission service, asynchronous evidence verification and optional additive firewall permissions. |
| Connection cleanup by broad identity or address | Conditional retirement of exclusively agent-owned flow state only. |

### Rollout gates

1. **Inventory the old policy.** Record how each NAS scope handles unknown
   and disabled accounts, invalid assignments and outages. Identify fixed
   and dynamically assigned networks per SSID and port. Verify that the
   NAS supplies enough information to select each policy. Flag any wired
   fallback that lacks proof of the port's current network. Check whether
   the new admission source preserves distinctions between rejection causes.
   Preview any change in who can join and where. Identify implicit protections previously
   provided by the absence of a delegation rule, cohort gating or a fixed
   role. Show the owner exactly which flows become reachable. Move any
   required permanent restrictions into explicit owner policy before cutover.
   Never generate or change owner rules automatically.
2. **Qualify the integration.** Version the Lanrith fallback hook, ownership
   proof, state layout and provider contracts together. Verify compatibility
   offline. Reject an incompatible pair without affecting basic networking.
   Never reinterpret a previously ignored group or old schema as an active
   grant. Require explicit migration with a before/after preview.
3. **Run in shadow.** Compare representative live decisions with expected
   access and actual topology. Verify provider completeness, timing and VLAN
   placement. Test the independent local admission policy with a lab NAS.
   Record discrepancies and resolve them before enabling writes.
4. **Qualify and stage.** Run all required suites against the exact candidate
   image and hardware. Retain source revisions, artifact digests, configuration
   fingerprints, sanitized inputs, seeds, timestamps, packet results,
   state diffs, timing distributions and skipped-test report. Sign off each
   AC row. Stage enforcement on a test router before wider deployment.
5. **Recover without disturbing the base.** Demonstrate emergency disable,
   version rollback and restart with no restored positive state. A rollback
   cannot reactivate retired sessions or old directory grants. Preserve owner
   networking and admission settings. Reconfirm the independent traffic
   controls before considering recovery complete.

The repository's `make check`, `make fuzz`, `make integration`, `make kernel`
and `make kernel-service` are starting points. Run privileged tests only in
isolated disposable environments with their required capabilities and no
host networking. Add missing provider, proxy, image and hardware tests to
the qualification pipeline. A passing compiler suite alone cannot establish
that a network is safe to deploy.
