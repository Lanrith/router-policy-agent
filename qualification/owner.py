"""Check the actual normalized site, compiled program and independent installation seal."""

import json
import os
import subprocess
from pathlib import Path

from qualification.network import require, run

SITE = Path("/work/site")
CONFIG = SITE / "etc/router-policy-agent/agent-v1.json"
READER = CONFIG.with_name("reader-v1.json")
RULESET = SITE / "usr/lib/lanrith-build/additive-shadow.nft"
SHADOW = SITE / "etc/nftables.conf"
EXTENSION = SITE / "usr/share/lanrith/policy-v3.nft"


def inspect(*command):
    return json.loads(subprocess.check_output(command))


def review():
    original = json.loads((SITE / "review.json").read_bytes())
    path = Path("/run/review.json")
    command = ["router-policy-check", "preview", path]
    path.write_text(json.dumps(original))
    report = inspect(*command)
    require(inspect(*command) == report, "repeatable review")
    require(
        report["newly_reachable"] == 1 and report["owner_rules_changed"] is False,
        "reachability",
    )
    after = report["admission_after"]
    policies = {scope["name"]: scope for scope in after["scopes"]}
    for name, admits in (
        ("fixed", True),
        ("wifi-guest", True),
        ("camera", False),
        ("wifi-camera", False),
    ):
        row = policies[name]
        rejection = row["on_verified_reject"]
        require(
            rejection["disabled_account"] == ("accept_local" if admits else "reject"),
            "reject action",
        )
        require(rejection["grant_eligible"] is False, "local admission supplies grants")
        require(
            ("disabled_account_can_join" in row["warnings"]) == admits,
            "disabled-account risk",
        )
    require(
        policies["wifi-guest"]["on_verified_reject"]["ordinary_networks_to_review"]
        == ["devices"],
        "local network",
    )
    require(after["ordinary_access"]["default"] == "deny", "baseline access")
    require(
        all(after["configured_services"]["devices"].values()),
        "ordinary service preview",
    )

    # A broad but dormant rule is still an owner decision.
    sample = original["records"]["groups"][0]
    sample["members"] = []
    sample["document"]["policy"] = json.dumps(
        {
            "schema_version": 3,
            "rules": [
                {
                    "id": "wide",
                    "direction": "to_device",
                    "protocol": "all",
                    "peer": {"internet": True},
                    "reason": "migration fixture",
                }
            ],
        }
    )
    for scope in original["inventory"]["scopes"]:
        scope.update(supplies_selector=False, has_cache_proof=False)
    path.write_text(json.dumps(original))
    changed = inspect(*command)
    require(changed["preview_sha256"] != report["preview_sha256"], "stale digest")
    require(
        changed["newly_reachable"] == 0 and changed["risk_count"] == 1, "dormant policy"
    )
    require(
        set(changed["risks"][0]["warnings"]) == {"internet_ingress", "all_protocols"},
        "missing risks",
    )
    require(len(changed["missing_selectors"]) == 4, "missing selectors")
    require(
        any(
            "missing_fixed_port_proof" in scope["warnings"]
            for scope in changed["admission_after"]["scopes"]
        ),
        "cache proof",
    )
    original["admission"]["scopes"]["fixed"]["networks"]["devices"] = 23
    path.write_text(json.dumps(original))
    require(
        subprocess.run(command, capture_output=True, check=False).returncode != 0,
        "mismatched VLAN accepted",
    )
    print(
        "T10 T12 migration, local access, prior restrictions and dormant policy checks passed",
        flush=True,
    )


def main():
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "isolated suite only",
    )
    require(os.listdir("/sys/class/net") == ["lo"], "network isolation")
    review()
    result = inspect("router-policy-check", "config", CONFIG)
    require(result["mode"] == "shadow", "mode")
    provider = inspect("router-policy-check", "provider", READER)
    config = json.loads(CONFIG.read_bytes())["installation"]
    require(config["directory_authority"] == provider["authority"], "reader authority")
    facts = json.loads((EXTENSION.parent / "policy-evidence-v1.json").read_bytes())
    interfaces = facts["interfaces"]
    flags = []
    for iface in interfaces:
        run("ip", "link", "add", iface, "type", "dummy")
        flags.extend(["--interface", iface])
    require("r3_" not in SHADOW.read_text(), "active hook in shadow")
    run("nft", "-c", "-f", str(SHADOW))
    run("nft", "-f", str(RULESET))
    run("nft", "-f", str(EXTENSION))
    observed = inspect("router-policy-profile", "inspect")
    inputs = ["--config", CONFIG, "--ruleset", RULESET, "--extension", EXTENSION]
    seal = inspect(
        "router-policy-profile",
        "compile",
        *inputs,
        *flags,
        "--kernel-sha256",
        observed["kernel_sha256"],
    )
    profile = Path("/run/owner-profile.json")
    profile.write_text(json.dumps(seal))
    require(
        inspect("router-policy-profile", "verify", *inputs, "--profile", profile)
        == seal,
        "profile",
    )
    require(seal["owner_revision"] == config["owner_revision"], "revision")
    run("nft", "add", "chain", "inet", "lanrith", "test_drift")
    require(
        inspect("router-policy-profile", "inspect")["kernel_sha256"]
        != observed["kernel_sha256"],
        "drift",
    )
    print("PASS reviewed owner profile, provider, ruleset and live drift")
