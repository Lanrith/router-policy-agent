# Policy agent tests

Run the commands below from the agent checkout on a disposable Linux amd64
test host. The Rust crates implement the product. Python controls the lab,
so tests can change a directory, stop the agent and observe packet delivery
from outside the process under test. The Debian packages contain none of
this directory.

## Start with the smallest useful check

| Command | What it exercises |
| --- | --- |
| `make check` | Rust unit tests, harness tests, formatting, Clippy, deterministic mutations and release checks |
| `make kernel` | Typed network updates in a fresh namespace |
| `make integration` | The same writer against the paired Lanrith firewall |
| `make capacity` | Maximum inputs, overflow and timed updates with and without CPU contention |
| `make fixtures` | Synthetic owner input for inspection, including migration examples |
| `make catalogue` | Required case identifiers and acceptance dependencies |

Use `RPA_SEED` and `RPA_CASES` with `make fuzz` to replay a mutation
stream. Capacity measurements describe the local machine. They do not
predict a router's throughput or p99 forwarding delay.

Kernel tests require nftables, iproute2, util-linux and permission to
create private user, mount, process and network namespaces. The hosted CI
runner uses an explicit privileged namespace launcher. Never attach a
production interface or run traffic tests on a working router.

## What the Python files do

| Area | Entry points | Purpose |
| --- | --- | --- |
| Guest lifecycle | [vm.py](vm.py), [guest.py](guest.py), [fixtures.py](fixtures.py) | Build the boot archive, start QEMU without an external network and collect results |
| Independent decisions | [oracle.py](suites/oracle.py), [differential.py](suites/differential.py) | Compute expected delivery from fixture inputs and check both endpoint contributions on fresh and existing connections |
| Forwarding | [network.py](suites/network.py), [kernel.py](suites/kernel.py), [translation.py](suites/translation.py) | Route packets over private links, including translated paths, using independent positive controls |
| Directory and admission | [providers.py](providers.py), [access.py](suites/access.py) | Run directory and RADIUS fixtures, change membership or placement and check ordinary access |
| Timing and recovery | [expiry.py](suites/expiry.py), [faults.py](suites/faults.py), [session_reuse.py](suites/session_reuse.py) | Measure withdrawal, stale-session retirement and recovery across cold boots |
| Packaging and services | [containers.py](containers.py), [installed.py](suites/installed.py), [service.py](suites/service.py) | Inspect package installation, generated systemd units, service boundaries and overload |
| Release evidence | [acceptance.py](acceptance.py), [performance.py](performance.py) | Verify [signed lab evidence](evidence.md) and recompute the performance gates offline |

The [guest suites](suites/) run inside disposable systems. The top-level
commands prepare them and validate their results. Only the guest suites and
the diagnostic formatter are copied into the guest Python package.

The files named `test_*.py` exercise the harness itself. The packet oracle
uses neither implementation as a reference. A missing positive control or
incomplete observation cannot establish an expected denial.

## Run the paired package suites

Follow the [release build instructions](../docs/security-maintenance.md) in
a clean checkout. Use the matching Lanrith source and its pinned Python
dependencies. Provide a private work directory, the fresh package directory
and an authenticated Lanrith Debian base with an independently verified
SHA-256. Keep credentials, site inventories, consoles and results outside
tracked files.

~~~sh
export LANRITH=../lanrith-rust
export BASE="$REVIEWED_DEBIAN_ARCHIVE" BASE_SHA256="$REVIEWED_BASE_DIGEST"
export PACKAGES="$NEW_RELEASE_DIR" WORK="$NEW_TEST_DIRECTORY"
python3 packaging/release.py --version "$CANDIDATE_VERSION" --output "$PACKAGES"
make lifecycle-prepare DEBIAN_CACHE="$PRIVATE_DEBIAN_CACHE"
make lifecycle DEBIAN_CACHE="$PRIVATE_DEBIAN_CACHE" > "$NEW_RECEIPT"
make qualify
~~~

Package lifecycle tests require rootless Podman. Preparation downloads
the pinned Debian image. Installation, reinstallation and purge run
without network access. VM tests require QEMU x86-64, e2fsprogs, OpenLDAP
tools, slapd and the system schema. Only the rollback guest shares a
temporary state volume between boots. Its inert profile cannot establish
signed-image rollback. QEMU uses an instruction-counted guest clock.

To repeat a single suite while developing, use a fresh work directory
with `make vm SUITES="differential"`. This runs the local source build.
For a packaged subset, pass repeated `--suite` arguments to Lanrith's
`scripts/qualify/policy_agent.py` and use a new output directory each time.

## Run the provider fixtures

Install OpenLDAP, Samba AD, the matching Samba Python bindings and OpenSSL.
Run the fixtures as an ordinary user with subordinate UID and GID mappings.
Only the preparation step downloads the pinned Authentik images.

~~~sh
export AUTHENTIK_CACHE="$PRIVATE_AUTHENTIK_CACHE"
make authentik-prepare
make qualify-providers
python3 "$LANRITH/scripts/qualify/policy_agent.py" --agent . \
    --base "$BASE" --base-sha256 "$BASE_SHA256" --packages "$PACKAGES" \
    --combine "$WORK/evidence" --combine "$WORK/providers" --output "$WORK/review"
~~~

The reviewer checks both revisions, package and guest hashes, advisory
assessments, traffic controls and receipts. Keep the review alongside
the exact inputs. Separate partial runs must cover each suite once.
A Samba fixture exercises the AD protocol. Compatibility with Microsoft
AD needs a Microsoft deployment, including real ACLs, paging and replication.

A complete local result covers functional checks. Deployment also requires
the reviewed [migration](../docs/operations.md#review-the-migration-offline),
a signed image and prior slot, and qualification on isolated hardware.
