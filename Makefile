CARGO ?= cargo
LANRITH ?= ../lanrith-rust
VERSION ?= $(shell cat VERSION)
WORK ?= target/qualification
SUITES ?= owner kernel differential retirement protocols service installed directory radius access translation tunnel faults
RPA_CASES ?= 65536

.PHONY: build fmt check test lint security fuzz kernel integration capacity catalogue review-lab fixtures vm qualify package help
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
	python3 qualification/netlink.py

## integration: Qualify publication against the paired Lanrith compiler
integration: kernel
	python3 qualification/netlink.py --lanrith "$(LANRITH)"

## capacity: Time the example limits on the local CPU and an isolated kernel
capacity:
	$(CARGO) test --locked --release -p linux --test capacity t11_example -- --ignored --nocapture
	python3 qualification/netlink.py --lanrith "$(LANRITH)" --capacity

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

## package: Stage audited Debian components in a new directory
package: check security
	python3 packaging/release.py --version "$(VERSION)" --output dist/release

## help: List build and qualification targets
help:
	@sed -n 's/^## //p' Makefile
