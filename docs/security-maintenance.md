# Rust component security and release admission

## Reproduce a candidate

Use a clean Git checkout on Linux amd64 with the pinned Rust 1.101.0
toolchain, cargo-audit 0.23.0, a native build toolchain, Python 3 and
dpkg-deb. Prepare a separate destination for each candidate. A local
build is an input to lab qualification. It has no release identity from
the protected publisher.

~~~sh
rustup toolchain install 1.101.0 --profile minimal --component rustfmt --component clippy
cargo install --locked cargo-audit --version 0.23.0
make build check security
python3 packaging/release.py --version "$CANDIDATE_VERSION" --output "$NEW_RELEASE_DIR"
~~~

Use a three-part decimal version. The build needs registry access to
populate the locked cache and a current advisory database. The package
builder checks the Git revision and working tree, uses a fresh target
directory and builds the workspace with Cargo frozen. It checks each
installed executable's digest and version. Go sources remain outside the
build graph.

| Evidence | Checks |
| --- | --- |
| Cargo.lock | Each registry archive must match its checksum. Extracted source files must agree with the archive. Each dependency must have license information and notices. |
| THIRD-PARTY-NOTICES | The inventory includes transitive dependencies and records their license expressions. Review the licenses on any graph change. |
| sbom.cdx.json | CycloneDX components bind the source revision, binary hashes and crate inventory. |
| security.txt | Structured compiler, source, binary, lockfile, notices and SBOM digests plus the complete RustSec report. The builder refuses missing dependencies, ignored advisories, warnings, findings or a database older than seven days. |
| component-release.json | Version, architecture, exact source commit, sizes and hashes of the three Debian packages and associated evidence. |

Each package carries the lockfile, cargo.json and notices under its own
/usr/share/doc directory. The helper package also provides the additive-v1
compatibility marker and operator alias. Installation alone starts no
services. The owner controls roles, credentials, firewall and boot policy.

## Authenticated publication

The [check workflow](../.github/workflows/check.yml) runs the controller
preflight, locked build, formatting, Clippy, tests, deterministic mutation
cases, kernel tests and dependency assessment. Keep the exact build,
collector and publisher pins consistent with
[maintenance-source.json](../security/maintenance-source.json).

The [release build](../.github/workflows/build-release.yml) rebuilds from
the protected revision and collects the approved change record. A fresh
runner attests the exact assets and saves offline verification bundles.
The pinned Lanrith publisher handles publication and the release record.
The one-day workflow handoffs expire independently of the release assets.
Retain the attested release, bundles, update record, reviewed tags and
publication evidence. Never infer signature validity from a local manifest.

The paired Lanrith build verifies the authenticated component selection.
Its Cargo verifier checks embedded metadata and the exact executable set,
cross-checks the full lockfile inventory, then uses a separate advisory
assessment. It rejects mismatched source or workflow revisions, changed
dependencies, missing notices and unknown package contents. Keep the
previous component pin until a real attested Rust release exists. Keep
the previous signed image and shared negative history through rollback.

## Updates

Review Rust toolchain, build, controller, registry, schema and dependency
graph changes explicitly. A controller change needs a reviewed signed
controller release and one coordinated update to the collector and every
reusable workflow pin. The paired maintenance code can evaluate
graph-preserving Cargo.lock patch updates against advisories. It checks
the proposed lockfile independently. Older components without a Cargo
workspace remain on their existing maintenance path. Do not enable
automatic approval until the protected controller and component policies
have been verified together.

On any accepted source, compiler, dependency, firewall or image change,
rebuild the evidence and repeat [qualification](../qualification/README.md) for
the resulting revision. A successful component publication never satisfies
the physical deployment gates by itself.
