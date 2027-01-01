"""Observe routed packets and independent controls across real directory edits."""

import itertools
import json
import os
import select
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event

from . import differential, directory, service
from . import kernel as k
from .network import (
    ask,
    endpoint,
    ip,
    isolated,
    mac,
    measurement,
    probe,
    require,
    run,
    topology,
)
from .oracle import Flow, Host, Lease, decide

SENSOR = "198.51.100.5"
SECOND = f"{3:016x}" + "3" * 32
SERVICE = 9000


def sensor(peers, expected=True):
    token, replies = ask(
        peers[1], "probe", 4, SERVICE, 0.08, 45678, endpoint(0, 4), SENSOR
    )
    received = ask(peers[0], "delivery", token)
    if any(
        9001 not in path or (SERVICE in path) != expected
        for path in [received, replies]
    ):
        measurement(
            failed_control={
                "static_request": 9001 in received,
                "static_reply": 9001 in replies,
                "expected": expected,
                "service_request": SERVICE in received,
                "service_reply": SERVICE in replies,
            }
        )
        state = service.health()
        counters = {
            key: state[key]
            for key in (
                "failures",
                "collection_age_ms",
                "directory_age_ms",
                "duration_ms",
            )
            if type(state.get(key)) is int
        }
        print(json.dumps({"control_health": counters}), flush=True)
        raise AssertionError("independent service")


class Evidence:
    """Account for both endpoints. Only the camera is a target for TCP grants."""

    def __init__(self, emit):
        self.emit = emit
        self.start = service.begin(emit, 1)
        self.renewed = self.start
        self.camera = {
            "admission_id": service.ID,
            "session_id": service.SESSION,
            "mac": mac(0),
            "attachment": "camera",
            "addresses": [endpoint(0, 4), endpoint(0, 6)],
            "vlan": 0,
            "delay_s": 0,
        }
        self.sensor = {
            "admission_id": SECOND,
            "session_id": "sensor-session",
            "mac": mac(1),
            "attachment": "sensor",
            "addresses": [SENSOR],
            "vlan": 0,
            "delay_s": 0,
        }
        emit(
            "admission",
            {
                "id": SECOND[16:],
                "device_key": mac(1),
                "mac": mac(1),
                "attachment": "sensor",
                "placement": "fixed",
                "expected_network": "lan1",
                "upstream": "accept",
                "reject_action": "reject",
                "accepted": True,
                "source": "upstream",
            },
        )
        self.second_start = int(time.time())
        emit("start", self.sensor | {"event_s": self.second_start, "session_s": 0})
        self.sample()

    def sample(self):
        now = int(time.time())
        if now - self.renewed >= 20:
            for report, origin in [
                (self.camera, self.start),
                (self.sensor, self.second_start),
            ]:
                self.emit(
                    "interim", report | {"event_s": now, "session_s": now - origin}
                )
            self.renewed = now
        k.refresh()
        service.facts(additional=[("lan1", mac(1), SENSOR)])

    @contextmanager
    def continuous(self):
        """A blocked provider edit must not also stop the owner and NAS clocks."""
        stop = Event()

        def sample():
            while not stop.wait(0.095):
                self.sample()

        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(sample)
            try:
                yield
            finally:
                stop.set()
                job.result(timeout=6)


class Monitor:
    """Bracket changes with probes on a continuous TCP connection and fresh tuples."""

    def __init__(self, peers, attempts):
        self.peers = peers
        self.attempts = attempts
        self.active = None
        self.independent = 0

    def observe(self, expected, monitor):
        before = k.now()
        source = self.active or next(self.attempts)
        token, replies = ask(
            self.peers[1], "probe", 4, 443, 0.065, source, endpoint(0, 4)
        )
        received = ask(self.peers[0], "delivery", token)
        after = k.now()
        require(9001 in received and 9001 in replies, ("static control", token))
        if monitor:
            sensor(self.peers)
            self.independent += 1
        delivered = 443 in received
        echoed = 443 in replies
        require(not echoed or delivered, "unexpected response")
        if echoed:
            self.active = source
        elif not expected:
            self.active = None
        return {
            "sequence": token,
            "source_port": source,
            "started_ms": before["utc_ms"],
            "finished_ms": after["utc_ms"],
            "delivered": delivered,
            "replied": echoed,
        }

    def wait(self, name, visible, enabled, extra, invalid, inactive):
        # Scope changes are verified in the data plane as well as the
        # status channel. A later status sample cannot replace a packet.
        end = time.monotonic() + 13
        unrelated = name != "empty_scope"
        stable = self.active is not None and enabled
        start = self.independent
        match = None
        last = None
        count = int(unrelated) + 2 * (int(enabled) + int(extra))
        probes = 0
        while time.monotonic() < end:
            attempt = self.observe(enabled, unrelated and name != "baseline")
            probes += 1
            good = attempt["delivered"] == attempt["replied"] == enabled
            if stable:
                require(good, ("continuous transfer interrupted", name, attempt))
            if good:
                match = match or attempt
            else:
                last = attempt
                match = None
            state = service.health()
            if (
                match
                and state.get("directory_started_ms", 0) >= visible
                and state["installation"] == "verified"
                and state["report"]["contributions"] == count
                and state["report"]["invalid_groups"] == invalid
                and state["report"]["inactive_rules"] == inactive
            ):
                break
            time.sleep(0.075)
        else:
            raise AssertionError("directory change")
        completed = state["directory_completed_ms"]
        require(
            visible
            <= state["directory_started_ms"]
            <= completed
            <= state["inspection_ms"],
            ("observation order", name),
        )
        if enabled:
            require(state["inspection_ms"] - visible <= 13_000, "addition late")
        else:
            require(
                match["finished_ms"] - completed < 2_000,
                ("withdrawal late", name, match),
            )
        sensor(self.peers, unrelated)
        measurement(
            test="T05",
            step=name,
            continuous=stable,
            samples=probes,
            independent_checks=self.independent - start + 1,
            last_prior=last,
            first_matching=match,
            read_complete_ms=completed,
            inspected_ms=state["inspection_ms"],
        )
        return state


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
    measurement(
        test="T03",
        step=name,
        edit_ms=edit,
        visible_ms=visible,
        read_ms=state["directory_started_ms"],
        completed_ms=state["directory_completed_ms"],
        inspected_ms=state["inspection_ms"],
        delivered_check_ms=k.now()["utc_ms"],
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
