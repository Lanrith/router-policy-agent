> **Historical Go documentation.** For the Rust implementation, start with the [current guide](../README.md) and [operator procedures](operations.md).

# Live WAN policy for the TUN backend

A version 2 network model includes `live_wan` in the signed baseline. The
version 1 model retains its existing static geometry. The TUN profile compiler
requires the exact initially empty, timed nftables objects for a live model.
The helper pins their names, types, hooks, limits and timeout. It allows element
changes only in the declared sets and maps. The router monitor owns the WAN
elements. The helper owns the existing identity and grant sets.

The helper reads the root-owned `/run/lanrith-wan/state.json` on each binding
sample, including startup and directory refresh. It checks the directory,
file identity, schema, canonical generation and ten-second boot-clock deadline.
An absent or stale publication closes positive ownership. An authenticated
offline publication contains no WAN addresses, prefixes or routes and still
permits independently verified local bindings. The observed link and delegated
subnet IDs must match the signed contract. An upstream ND address never
supplies client address space. A smaller lease can remove a subnet but cannot
change its ID.

The monitor runs independently of the directory service. Live WAN NAT uses
`wan_nat4` and `wan_nat6`. With delegation, `wan_pd_owned` covers the provider
allocations, and `wan_pd_<hex-id>` contains only the assigned LAN /64s. The
optional `wan_pd_in` and `wan_pd_out` maps mirror service addresses on their
reserved subnet. Smaller leases permit outbound service translation only.
Existing explicit restrictions remain part of the immutable baseline.

## Managed IPv6 clients

The enrolled binding publisher can qualify an exact `Framed-IPv6-Address` on
a current authenticated session with the reported VLAN. It requires matching
REACHABLE NDP evidence from two reads of the pinned host VLAN and parent, with
the same MAC and no competing claim. A fresh confirmation must postdate the
session start. Prefix reports, interface IDs, inferred addresses and stale
neighbour entries provide no grant. Each additional privacy address requires
its own report and confirmation. A NAS that omits these attributes cannot
enable managed native IPv6. The shadow collector remains diagnostic.

The helper checks each address against its current interface and subnet and
excludes router and service addresses. A current delegated address needs both
a fresh attachment and a separate directory grant. A monitor refresh cannot
extend directory authorization. When a binding changes under the same MAC
classification, the helper withdraws its keys and deletes its exact connection
tuples and translation aliases before reopening the updated bindings. Lost
evidence or a changed MAC cohort follows the full sealed transition.

The helper and collector packages identify this interface with
`live-wan-v2` and `ipv6-ownership-v1` under `/usr/share/router-policy-agent`.
Install only matching authenticated releases.
