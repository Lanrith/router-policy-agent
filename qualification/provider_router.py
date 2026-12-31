"""Use a real, isolated provider for T01 and T03 with real forwarded TCP flows."""

import itertools
import json
import os
import select
import sys
from pathlib import Path

from qualification import differential, directory, service
from qualification import kernel as k
from qualification.network import (
    ask,
    endpoint,
    ip,
    isolated,
    mac,
    probe,
    require,
    run,
    topology,
)
from qualification.oracle import Flow, Host, Lease, decide
from qualification.provider_traffic import SENSOR, Evidence, Monitor, sensor

FIXTURE = Path("/run/provider")
CAMERA = Host(endpoint(0, 4), "devices", "monitor")
SPARE = Host("192.0.2.3", "devices", "spare")
HOME = Host(endpoint(1, 4), "home")
CLIENTS = [HOME, Host("198.51.100.3", "home"), Host("198.51.100.4", "home")]
LEASE = Lease(
    "monitor", "to_device", ("network", "home"), "tcp", ((443, 443),), (90_000,)
)
ATTEMPTS = itertools.count(43100)


def packet(peers, enabled, client=HOME, target=CAMERA, port=443, *, extra=False):
    rules = [LEASE] if enabled else []
    if extra:
        rules.append(
            Lease(
                "monitor",
                "to_device",
                ("network", "home"),
                "tcp",
                ((444, 444),),
                (90_000,),
            )
        )
    expected, reply, basis = decide(Flow(client, target, "tcp", port), leases=rules)
    print(json.dumps({"oracle": basis, "membership": enabled}), flush=True)
    probe(
        peers,
        int(client.network == "home"),
        4,
        port,
        expected,
        0.14,
        next(ATTEMPTS),
        target.address,
        address=client.address,
        expected_reply=reply,
    )


def action(name, monitor):
    print("POLICY_FIXTURE_STEP " + name, flush=True)
    # Keep checking the unrelated live flow during slow edits. Emptying
    # the entire provider scope intentionally retires that flow as well.
    if name != "empty_scope":
        while not select.select([sys.stdin], [], [], 0.075)[0]:
            sensor(monitor.peers)
            monitor.independent += 1
    require(sys.stdin.readline().strip() == "done", ("provider edit failed", name))


def observe(monitor, name, enabled, *, extra=False, invalid=0, inactive=0):
    edit = k.now()["utc_ms"]
    if name != "baseline":
        action(name, monitor)
    visible = k.now()["utc_ms"]
    state = monitor.wait(name, visible, enabled, extra, invalid, inactive)
    packet(monitor.peers, enabled)
    if extra or inactive or name == "no_attribute":
        packet(monitor.peers, enabled, port=444, extra=extra)
    print(
        json.dumps(
            {
                "test": "T03",
                "step": name,
                "edit_ms": edit,
                "visible_ms": visible,
                "read_ms": state["directory_started_ms"],
                "completed_ms": state["directory_completed_ms"],
                "inspected_ms": state["inspection_ms"],
                "delivered_check_ms": k.now()["utc_ms"],
            }
        ),
        flush=True,
    )


def experiment(peers):
    # Disjoint home identities, and a spare endpoint on the camera link.
    for alias, index in [
        (CLIENTS[1], 1),
        (CLIENTS[2], 1),
        (SPARE, 0),
        (Host(SENSOR, "home"), 1),
    ]:
        ask(
            peers[index],
            "ip",
            "addr",
            "add",
            alias.address + "/24",
            "dev",
            f"peer{index}",
        )
        ask(peers[index], "listen", 4, alias.address)
        ip(
            "neigh",
            "replace",
            alias.address,
            "lladdr",
            mac(index),
            "nud",
            "permanent",
            "dev",
            f"lan{index}",
        )
    before = differential.fingerprint()
    emit = service.evidence_source()
    with k.daemon("helper", "serve", k.SOCK), service.workers():
        monitor = Monitor(peers, ATTEMPTS)
        with Evidence(emit).continuous(), k.daemon("reader", "serve"):
            observe(monitor, "baseline", False)
            packet(peers, False, target=SPARE)
            observe(monitor, "add", True)
            original = directory.identities()
            require(len(original) == 3, "group identities")
            for client in CLIENTS[1:]:
                packet(peers, True, client=client)
            packet(peers, True, port=444)
            packet(peers, True, target=SPARE)
            packet(peers, True, client=CAMERA, target=HOME)
            observe(monitor, "rename", True)
            require(original == directory.identities(), "rename changed grant identity")
            observe(monitor, "disable", False)
            observe(monitor, "enable", True)
            observe(monitor, "remove", False)
            observe(monitor, "restore", True)
            observe(monitor, "duplicate", False)
            observe(monitor, "unique", True)
            observe(monitor, "two", True, extra=True)
            observe(monitor, "unresolved", True, inactive=1)
            observe(monitor, "two", True, extra=True)
            for name in (
                "no_attribute",
                "empty_rules",
                "bad_json",
                "old_schema",
                "bad_sibling",
            ):
                observe(
                    monitor,
                    name,
                    False,
                    invalid=int(name in {"bad_json", "old_schema", "bad_sibling"}),
                )
                observe(monitor, "restore_policy", True)
            observe(monitor, "recreate_user", False)
            observe(monitor, "restore", True)
            require(
                original != directory.identities(),
                "recreated device inherited its episode",
            )
            before_delete = directory.identities()
            observe(monitor, "delete", False)
            observe(monitor, "recreate_group", False)
            observe(monitor, "add", True)
            require(
                before_delete != directory.identities(),
                "recreated group retained identity",
            )
            observe(monitor, "empty_scope", False)
    require(before == differential.fingerprint(), "boot, owner or routes changed")
    run(k.PREFIX + "recover", "verify")


def main():
    isolated()
    # Match the system manager default for root-owned parent directories.
    os.umask(0o022)
    require(os.environ.get("POLICY_ISOLATED_TEST") == "yes", "private fixture only")
    config = json.loads((FIXTURE / "reader.json").read_bytes())
    require(config["endpoint"].startswith("127.0.0.1:"), "loopback provider only")
    check = json.loads(
        run(
            k.PREFIX + "reader",
            "check",
            str(FIXTURE / "reader.json"),
            "--ca",
            str(FIXTURE / "ca.pem"),
            "--password-file",
            str(FIXTURE / "bind"),
        )
    )
    require(check["complete"] and check["active_devices"] == 2, "initial directory")
    site = k.site()
    site["topology"]["ports"].append(
        {"nas_id": "wired-switch", "attachment": "sensor", "networks": ["lan1"]}
    )
    site.update(
        issuer=config["issuer"],
        directory_authority=check["authority"],
        timing={"directory_ms": 5000, "read_ms": 4800, "source_lag_ms": 0},
    )
    with topology() as peers:
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": site},
            base=differential.ruleset([]),
        )
        k.initialize()
        k.save(k.CONF / "reader-v1.json", config, k.GROUP)
        directory.credential(FIXTURE / "ca.pem", "ca.pem")
        directory.credential(FIXTURE / "bind", "bind-password")
        experiment(peers)
    print(
        "T01 T03 " + config["provider"] + " routed provider checks passed", flush=True
    )


if __name__ == "__main__":
    from qualification.diagnostics import checked_main

    checked_main(main)
