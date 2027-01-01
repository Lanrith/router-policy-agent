CARGO ?= cargo
LANRITH ?= ../lanrith-rust
VERSION ?= $(shell cat VERSION)
WORK ?= target/qualification
AUTHENTIK_CACHE ?= $(WORK)/authentik
DEBIAN_CACHE ?= $(WORK)/debian
SUITES ?= owner kernel differential retirement protocols service installed rollback directory radius radius_matrix access translation tunnel owner_tunnel session_reuse faults
RPA_CASES ?= 65536

.PHONY: build fmt check test lint security fuzz kernel integration capacity providers samba authentik-prepare authentik catalogue review-lab fixtures lifecycle-prepare lifecycle vm qualify qualify-providers package help
## build: Build the seven Rust commands for Linux
build:
	$(CARGO) build --locked --workspace --release

## fmt: Format Rust
fmt:
	$(CARGO) fmt --all

## lint: Enforce pinned Rust formatting and warnings
lint:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --locked --workspace --all-targets -- -D warnings

## test: Run deterministic tests without network or elevated privileges
test:
	$(CARGO) test --locked --workspace
	python3 -m unittest discover -s qualification -p 'test_*.py'

## fuzz: Mutate policy, IPC, state, journal, provider, evidence and expansion inputs
fuzz:
	RPA_CASES=$(RPA_CASES) $(CARGO) test --locked --workspace --release t02_fuzz -- --nocapture

## check: Check sources, service tests, mutation tests and maintenance provenance
check: lint test fuzz
	python3 packaging/check-maintenance.py

## security: Verify the complete dependency graph and collect license notices
security:
	mkdir -p target
	$(CARGO) audit --json --deny warnings > target/rustsec.json
	python3 packaging/collect-notices.py --output target/THIRD-PARTY-NOTICES

## kernel: Prove kernel generation fencing inside a fresh network namespace
kernel:
	python3 qualification/netlink.py $(NETLINK_FLAGS)

## integration: Qualify publication against the paired Lanrith compiler
integration: kernel
	python3 qualification/netlink.py $(NETLINK_FLAGS) --lanrith "$(LANRITH)"

## capacity: Time the example limits on the local CPU and an isolated kernel
capacity:
	$(CARGO) test --locked --release -p linux --test capacity t11_example -- --ignored --nocapture
	python3 qualification/netlink.py $(NETLINK_FLAGS) --lanrith "$(LANRITH)" --capacity
	python3 qualification/netlink.py $(NETLINK_FLAGS) --lanrith "$(LANRITH)" --capacity --contention

## providers: Run local OpenLDAP and Samba AD transport and schema checks
providers: build
	python3 qualification/providers.py openldap
	python3 qualification/providers.py samba

## samba: Run the Samba AD checks and the offline T01 packet experiment
samba: build
	@test -n "$(BASE)" && test -n "$(BASE_SHA256)"
	python3 qualification/providers.py samba --lanrith "$(LANRITH)" \
		--base "$(BASE)" --base-sha256 "$(BASE_SHA256)"

## authentik-prepare: Fetch pinned Linux amd64 fixtures into a private rootless cache
authentik-prepare:
	python3 qualification/authentik_lab.py prepare --cache "$(AUTHENTIK_CACHE)"

## authentik: Run the offline Authentik LDAP and forwarding tests
authentik: build
	@test -n "$(BASE)" && test -n "$(BASE_SHA256)"
	python3 qualification/authentik_lab.py run --lanrith "$(LANRITH)" \
		--cache "$(AUTHENTIK_CACHE)" --base "$(BASE)" --base-sha256 "$(BASE_SHA256)"

## catalogue: Print mandatory VM and lab cases and AC01 through AC19
catalogue:
	python3 -m qualification.acceptance catalogue

## review-lab: Verify existing signed evidence without access to a router
review-lab:
	python3 -m qualification.acceptance verify "$(BUNDLE)" --public-key "$(LAB_PUBLIC_KEY)" \
		--image "$(IMAGE)" --agent "$(AGENT_COMMIT)" --lanrith "$(LANRITH_COMMIT)"

## fixtures: Generate the isolated synthetic router configuration
fixtures:
	python3 qualification/fixtures.py --lanrith "$(LANRITH)" --output "$(WORK)/fixtures"

## lifecycle-prepare: Preload the paired Debian builder image in a private rootless cache
lifecycle-prepare:
	python3 qualification/package_lifecycle.py prepare --lanrith "$(LANRITH)" --cache "$(DEBIAN_CACHE)"

## lifecycle: Install, reinstall and remove the exact packages without network or host mounts
lifecycle:
	@test -n "$(PACKAGES)"
	@python3 qualification/package_lifecycle.py run --lanrith "$(LANRITH)" --cache "$(DEBIAN_CACHE)" --packages "$(PACKAGES)"

## vm: Run offline QEMU guests with a digest-pinned Debian base
vm: build fixtures
	@test -n "$(BASE)" && test -n "$(BASE_SHA256)"
	@set -e; for suite in $(SUITES); do \
		python3 qualification/vm.py --base "$(BASE)" --base-sha256 "$(BASE_SHA256)" \
			--work "$(WORK)/$$suite" --suite "$$suite" --fixtures "$(WORK)/fixtures" \
			--binaries target/release; \
	done

## qualify: Test an exact candidate package set and retain paired VM receipts
qualify:
	@test -n "$(BASE)" && test -n "$(BASE_SHA256)" && test -n "$(PACKAGES)"
	python3 "$(LANRITH)/scripts/qualify/policy_agent.py" --agent . --base "$(BASE)" \
		--base-sha256 "$(BASE_SHA256)" --packages "$(PACKAGES)" --output "$(WORK)/evidence"

## qualify-providers: Exercise the verified reader and package set in three local LDAP fixtures
qualify-providers:
	@test -n "$(BASE)" && test -n "$(BASE_SHA256)" && test -n "$(PACKAGES)"
	python3 "$(LANRITH)/scripts/qualify/policy_agent.py" --agent . --base "$(BASE)" \
		--base-sha256 "$(BASE_SHA256)" --packages "$(PACKAGES)" --output "$(WORK)/providers" \
		--provider openldap --provider samba_ad --provider authentik --authentik-cache "$(AUTHENTIK_CACHE)"

## package: Stage audited Debian components in a new directory
package: check security
	python3 packaging/release.py --version "$(VERSION)" --output dist/release

## help: List build and qualification targets
help:
	@sed -n 's/^## //p' Makefile
