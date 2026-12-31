> **Historical Go documentation.** For the Rust implementation, start with the [current guide](../README.md) and [operator procedures](operations.md).

# TUN policy integration

Lanrith builds the ordered access program into nftables. The TUN helper publishes
fresh device bindings, classification history and expiring directory grants into
that program's fixed sets. Stock TAYGA owns packet translation and dynamic source
allocation; Linux conntrack and source NAT handle connection state and egress.

NAT64 checks requests and replies in IPv6 on the client-facing side of its TUN
interface. NAT46 checks them in IPv4. The other side admits only the configured
translator's transit traffic. Enabling a translator grants no client access.
Physical source validation, protected destinations and managed-device identity
checks still precede owner permission.

The image finalizer runs `router-policy-profile -backend tun` against the compiled
baseline, numeric nftables listing and physical guard program. It installs the
resulting pinned profile and removes the intermediate inputs. The deployed helper
receives strict JSON, immutable program hashes and fixed executable paths. It does
not read owner YAML or compile an access program at startup.

Set publication preserves the directory and ownership evidence deadlines. A grant
belongs to the same association/address ownership episode that produced it. A
replacement binding cannot inherit the previous owner's grant. Revocation and
shutdown clear permission before retiring connections. Program drift prevents
positive writes while still allowing permission removal.

## Connection ownership

All connection deletions are confined to zone zero. Identity withdrawal selects
the reserved `lanrith-identity` label. Startup and recovery also retire flows
marked for directory grants (`0x4c520002`). Address changes narrow these same
selectors to an exact endpoint in either direction. The owner mark
(`0x4c520001`), translator transit mark (`0x4c520003`) and an IP address alone
never authorize deletion. A translated leg carrying the identity label is
still subject to withdrawal. Cleanup failure stops republication without
retrying with a wider filter.

The startup gate still protects forwarding during policy transitions. Retaining
connection state does not grant permission to send a packet.

## Accounting recovery

The incremental collector treats a well-formed NAS timestamp outside the allowed
clock window as uncertain evidence. It checks provenance and all fields before
advancing the journal cursor. A skewed Start cannot establish a binding, a skewed
interim withholds that session, and a Stop still retires it. A valid follow-up
requires the usual Start and duration checks. Malformed events still fail
collection. Standalone history replay retains strict timestamp validation.

## Startup and qualification

Startup restores deny-only history and waits for a fresh binding publication before
reporting readiness to systemd. An explicitly incomplete publication keeps access
closed and is retried. A missing, unsafe or corrupt store requires the existing
initialization or recovery operation; startup does not silently create one.

The published legacy profile format remains supported by this component for older
images. TUN selection does not initialize its allocation supervisor, attachment
observers or packet witnesses. The former experimental replacements are absent
from this release branch.

Unit, race and native packet tests qualify the component boundary. Complete-image
boot, credential provisioning, rollback and physical performance need separate
qualification against the exact image that will be installed.
