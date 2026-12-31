# Lanrith Policy Agent

The Rust agent adds time-limited permissions to Lanrith's unmatched routed
fallback. A device can contribute a grant when an active directory identity,
a direct policy group, a current upstream RADIUS admission, accounting,
the actual attachment and an exact address all agree. A matching contribution
from either endpoint suffices. The router retains its ordered static policies,
protected paths, later checks and ordinary network services.

**Installation defaults to disabled.** This is a Linux amd64 candidate.
Production approval requires an exact signed component and platform image,
a successful review on isolated equipment and complete evidence for AC01
through AC19. A passing local build, package check or VM run covers only
its named tests. Keep operational routers out of qualification.

## Start offline

Use the pinned Rust 1.101.0 toolchain with the 2024 edition. Build on Linux
with rustup, a native C compiler, CMake, Python 3 and the committed lockfile.
The native toolchain builds the TLS dependency. These commands only build
and check local inputs.

~~~sh
rustup toolchain install 1.101.0 --profile minimal --component rustfmt --component clippy
make check
make build
target/release/router-policy-check policy examples/v3/camera.json
target/release/router-policy-check config examples/v3/disabled.json
target/release/router-policy-check provider examples/ldap/samba_ad.json
~~~

The three example provider maps use synthetic endpoints. A provider check
validates the mapping and prints its authority digest. Only the reader's
explicit check and service modes connect to a directory. Never place a real
password, trust anchor, admission record or site inventory in this tree.

| Package | Commands in /usr/bin |
| --- | --- |
| router-policy-reader | router-policy-reader |
| router-policy-collector | router-policy-collector |
| router-policy-helper | router-policy-helper, router-policy-profile, router-policy-check, router-policy-status, router-policy-recover |

The operator alias router-policy-operator-status resolves to router-policy-status.
Each executable accepts --help, --version and the package probe -version.
Installing the packages alone starts no service and changes no firewall.

## Source map

| Crate | Responsibility |
| --- | --- |
| [policy](crates/policy/src) | Strict schema 3 parsing, peer and transport matching, clock arithmetic |
| [evidence](crates/evidence/src) | TLS directory adapters, local journal replay and per-address ownership |
| [reconcile](crates/reconcile/src) | Single-owner state transitions, durable negative history, expiry and offline comparison |
| [linux](crates/linux/src) | Bounded local IPC, control state, kernel inspection and typed Netlink publication |
| [cli](crates/cli/src) | Seven command entry points and separately authenticated service roles |

The paired Lanrith compiler owns network definitions, scoped FreeRADIUS
admission, systemd units, evidence samplers and the immutable firewall
extension. The legacy Go tree and its original examples remain for source
history. Cargo, the release builder and the independent oracle use the Rust
workspace and schema 3 fixtures.

## Review and qualification

* [Specification](docs/policy-agent-specification.md) defines observable behavior.
* [Migration checklist](docs/policy-agent-migration.md) lists the owner decisions.
* [Operator guide](docs/operations.md) covers evidence, review, startup, diagnostics and emergency withdrawal.
* [Qualification guide](docs/qualification.md) maps the executable tests to the release gates.
* [Physical evidence](docs/physical-evidence.md) explains the offline signed evidence reviewer.
* [Security maintenance](docs/security-maintenance.md) describes packaging and authenticated release admission.

Use make help for the complete target list. Run privileged packet tests
only in disposable environments. The supported paired layout uses sibling
checkouts named router-policy-agent-rust and lanrith-rust. Pass LANRITH to
make when the platform checkout is elsewhere.
