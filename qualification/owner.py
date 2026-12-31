"""Check the actual normalized site, compiled program and independent installation seal."""

import json
import os
import subprocess
from pathlib import Path

from qualification.network import require, run

SITE = Path("/work/site")
CONFIG = SITE / "etc/router-policy-agent/agent-v1.json"
READER = CONFIG.with_name("reader-v1.json")
RULESET = SITE / "etc/nftables.conf"
EXTENSION = SITE / "usr/share/lanrith/policy-v3.nft"


def inspect(*command):
    return json.loads(subprocess.check_output(command))


def main():
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "isolated suite only",
    )
    require(os.listdir("/sys/class/net") == ["lo"], "network isolation")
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
