"""T04 retirement on a live NAT64 service with independent static access."""

import ipaddress
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Event

from qualification import kernel as k
from qualification import owner_tunnel as tun
from qualification import service
from qualification.network import ask, ip, mac, require, run, topology

ROOT = Path("/work/reuse")
M = 3
H = 2
OLD = 37443
STABLE = 38443
NEXT = 39443


def load(name):
    return json.loads((ROOT / name).read_bytes())


def measure(camera, alias, pairs):
    """Four passive forwarding counters per client. No action changes a verdict."""
    lines = [
        "table inet t04_receipts {",
        " chain legs { type filter hook forward priority 310; policy accept;",
    ]
    for client in (M, H):
        v6, mapped = pairs[client]
        lines.extend(
            [
                f" ip6 saddr {v6} ip6 daddr {alias} tcp dport 443 counter",
                f" ip saddr {mapped} ip daddr {camera} tcp dport 443 counter",
                f" ip saddr {camera} ip daddr {mapped} tcp sport 443 counter",
                f" ip6 saddr {alias} ip6 daddr {v6} tcp sport 443 counter",
            ]
        )
    return "\n" + "\n".join([*lines, " }", "}", ""])


def counters():
    entries = json.loads(
        run("nft", "-j", "list", "chain", "inet", "t04_receipts", "legs")
    )
    values = [
        item["counter"]["packets"]
        for entry in entries["nftables"]
        for item in entry.get("rule", {}).get("expr", [])
        if "counter" in item
    ]
    require(len(values) == 8, "translation leg instrumentation")
    return values


class Traffic:
    def __init__(self, peers, data):
        self.peers = peers
        devices, home = data["topology"]["networks"]
        self.camera = tun.address(devices, 4)
        network = tun.prefix(home, 6)
        vlan = home["link"]["vlan"]
        ask(
            peers[1],
            "ip",
            "addr",
            "add",
            f"{network[M]}/{network.prefixlen}",
            "dev",
            f"peer1.{vlan}",
            "nodad",
        )
        ip(
            "neigh",
            "replace",
            str(network[M]),
            "lladdr",
            mac(1),
            "nud",
            "permanent",
            "dev",
            home["link"]["interface"],
        )
        self.opened = {}
        mappings = [
            m
            for translator in data["translators"]
            for m in translator["mappings"]
            if m["kind"] == "nat64"
        ]
        self.pairs = {}
        for index in (M, H):
            v6 = str(network[index])
            (entry,) = [m for m in mappings if m["ipv6"] == v6]
            self.pairs[index] = v6, entry["ipv4"]
        (prefix,) = {item["prefix"] for item in mappings}
        self.alias = str(
            ipaddress.IPv6Network(prefix)[int(ipaddress.IPv4Address(self.camera))]
        )
        self.monitor = measure(self.camera, self.alias, self.pairs)
        self.source = 40100
        self.rounds = 0

    def fresh(self):
        self.source += 1
        return self.source

    def attempt(self, index, source):
        address = self.pairs[index][0]
        token, replies = ask(
            self.peers[1], "probe", 6, 443, 0.065, source, self.alias, address
        )
        received = ask(self.peers[0], "delivery", token)
        require(9001 in received and 9001 in replies, "independent UDP control")
        if 443 in received and source in (STABLE, OLD, NEXT):
            self.opened.setdefault((index, source), token)
        return 443 in received, 443 in replies

    def reverse(self, index, source):
        v6, _ = self.pairs[index]
        token = f"push-{self.fresh()}"
        require(
            ask(self.peers[0], "push", self.opened[index, source], token),
            "no server socket",
        )
        return ask(self.peers[1], "receive", 6, 443, source, self.alias, v6, token)

    def static(self):
        require(all(self.attempt(M, STABLE)), "static stream interrupted")
        require(self.reverse(M, STABLE), "static reverse interrupted")
        require(all(self.attempt(M, self.fresh())), "fresh static request")
        self.rounds += 1

    def check(self, stage, *, fresh, existing=None):
        before = counters()
        self.static()
        if existing is not None:
            require(self.attempt(H, OLD) == (existing, existing), "old request")
            require(self.reverse(H, OLD) == existing, "old reverse")
        require(self.attempt(H, self.fresh()) == (fresh, fresh), "new connection")
        after = counters()
        legs = [a - b for a, b in zip(after, before, strict=True)]
        require(min(legs[:4]) > 0, "missing static leg")
        if fresh:
            require(min(legs[4:]) > 0, "missing policy leg")
        else:
            require(not any(legs[4:]), "retired traffic crossed a translation leg")
        print(
            json.dumps(
                {
                    "test": "T04",
                    "stage": stage,
                    "static_legs": legs[:4],
                    "policy_legs": legs[4:],
                    "existing": existing,
                    "fresh": fresh,
                }
            ),
            flush=True,
        )

    def busy(self, ready, end):
        samples = []
        while not end.is_set():
            self.static()
            start = time.monotonic_ns()
            forward = self.attempt(H, OLD)
            reverse = self.reverse(H, OLD)
            recent = self.attempt(H, self.fresh())
            samples.append((start, time.monotonic_ns(), (*forward, reverse, *recent)))
            ready.set()
            end.wait(0.025)
        return samples


def login(emit, session, nonce, traffic):
    accepted = emit(
        "admission",
        {
            "id": nonce * 32,
            "mac": mac(0),
            "device_key": mac(0),
            "attachment": "camera",
            "placement": "fixed",
            "expected_network": "devices",
            "upstream": "accept",
            "reject_action": "reject",
            "accepted": True,
            "source": "upstream",
        },
    )
    require(accepted is not None, "missing authenticated admission")
    report = {
        "admission_id": accepted,
        "session_id": session,
        "attachment": "camera",
        "mac": mac(0),
        "addresses": [traffic.camera],
        "vlan": 22,
        "event_s": int(time.time()),
        "delay_s": 0,
        "session_s": 0,
    }
    emit("start", report)
    return report


def stop(emit, report):
    emit("stop", {name: report[name] for name in ("admission_id", "session_id")})


def submit():
    rule = dict(
        service.RULE,
        direction="to_device",
        peer={"network": "home"},
        protocol="tcp",
        ports=[443],
    )
    records = service.groups([(1, 443)])
    records["groups"][0]["document"]["policy"] = service.encode(
        {"schema_version": 3, "rules": [rule]}
    ).decode()
    service.submit(records)


class Trial:
    def __init__(self, traffic, data):
        self.traffic = traffic
        self.data = data
        self.generation = 1
        self.claim = True

    def refresh(self):
        start = k.now()
        claim = {
            "kind": "dhcp",
            "network": "devices",
            "mac": mac(0),
            "address": self.traffic.camera,
            "generation": self.generation,
            "state": "current",
            "observed": {
                "observed_ms": start["utc_ms"],
                "valid_until_ms": start["utc_ms"] + 65000,
            },
        }
        links = {"verified": ["devices", "home"], "assignments": []}
        k.save(
            k.DATA / "facts.json",
            {
                "schema": 2,
                "topology_generation": 1,
                "before": dict(**links, sampled=start),
                "after": dict(**links, sampled=k.now()),
                "addresses": [claim] if self.claim else [],
            },
            k.GROUP,
        )
        k.refresh(lambda routes: tun.projection(self.data, routes))

    def wait(self, count):
        until = time.monotonic() + 6
        after = k.now()["utc_ms"]
        while time.monotonic() < until:
            self.refresh()
            self.traffic.static()
            view = service.health()
            if (
                (view.get("last_collection_ms") or 0) >= after
                and view["installation"] == "verified"
                and view["report"]["contributions"] == count
                and (view.get("inspection_ms") or 0) >= after
            ):
                return
            time.sleep(0.05)
        raise AssertionError("unconfirmed session transition")

    def withdraw(self, emit, original):
        initial = self.traffic.rounds
        ready = Event()
        end = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            watching = pool.submit(self.traffic.busy, ready, end)
            try:
                require(ready.wait(1), "no positive control")
                start = time.monotonic_ns()
                stop(emit, original)
                # Same authenticated NAS, address, MAC, ID and admission reference.
                # Only the accounting changed. The data path and lease stay up.
                emit("start", original | {"event_s": int(time.time())})
                cutoff = start + 2_000_000_000
                while (
                    time.monotonic_ns() < cutoff + 500_000_000 and not watching.done()
                ):
                    self.refresh()
                    time.sleep(0.065)
            finally:
                end.set()
            samples = watching.result(timeout=2)
        require(all(samples[0][2]) and samples[0][1] <= start, "initial streams")
        rejected = [
            last
            for first, last, values in samples
            if first >= start and not any(values)
        ]
        require(rejected and rejected[0] <= cutoff, "late withdrawal")
        after = sum(first >= cutoff for first, _, _ in samples)
        require(after, "no post-cutoff sample")
        require(self.traffic.rounds - initial == len(samples), "missing control")
        require(
            all(not any(v) for t, _, v in samples if t >= rejected[0]),
            "retired session returned",
        )
        print(
            json.dumps(
                {
                    "test": "T04",
                    "step": "reuse",
                    "samples": len(samples),
                    "withdrawal_bound_ns": rejected[0] - start,
                    "static_rounds": self.traffic.rounds - initial,
                    "post_cutoff_samples": after,
                }
            ),
            flush=True,
        )

    def run(self):
        emit = service.evidence_source()
        self.refresh()
        with (
            k.daemon("helper", "serve", k.SOCK),
            k.daemon("reconcile", "reconcile", service.STATUS),
            ExitStack() as services,
        ):
            # The reconciler rejects samples taken before its own startup.
            self.refresh()
            services.enter_context(k.daemon("collector", "serve"))
            submit()
            self.wait(0)
            # NAS timestamps are whole seconds. A delay measured from
            # process spawn can expire before the first accepted sample.
            ready = k.now()["utc_ms"]
            self.traffic.check("empty", fresh=False)
            until = time.monotonic() + 1.5
            while k.now()["utc_ms"] // 1000 <= ready // 1000:
                require(time.monotonic() < until, "test clock stalled")
                self.refresh()
                time.sleep(0.05)
            original = login(emit, "same-session", "3", self.traffic)
            require(original["event_s"] * 1000 > ready, "pre-start observation")
            self.wait(1)
            require(all(self.traffic.attempt(H, OLD)), "open translated stream")
            self.traffic.check("before", fresh=True, existing=True)
            self.withdraw(emit, original)
            self.wait(0)
            self.traffic.check("retired", fresh=False, existing=False)
            emit("start", original)
            emit("interim", original | {"session_s": 1})
            self.wait(0)
            self.traffic.check("replay", fresh=False, existing=False)
            emit("nas_off")
            emit("nas_on")
            emit("start", original | {"event_s": int(time.time())})
            self.wait(0)
            self.traffic.check("restart", fresh=False, existing=False)
            self.claim = False
            self.refresh()
            # Even the NAS session ID can repeat. A new upstream decision
            # and a current address observation identify this incarnation.
            current = login(emit, original["session_id"], "4", self.traffic)
            require(
                current["admission_id"] != original["admission_id"], "same admission"
            )
            self.wait(0)
            self.traffic.check("no-proof", fresh=False, existing=False)
            self.generation += 1
            self.claim = True
            self.wait(1)
            self.traffic.check("new-episode", fresh=True, existing=False)
            require(all(self.traffic.attempt(H, NEXT)), "fresh TCP")
            require(self.traffic.reverse(H, NEXT), "new reverse")
            emit("interim", original | {"event_s": int(time.time()), "session_s": 5})
            stop(emit, original)
            self.wait(1)
            self.traffic.check("delayed-stop", fresh=True, existing=False)
            require(all(self.traffic.attempt(H, NEXT)), "old stop affected new session")
            require(self.traffic.reverse(H, NEXT), "new reverse interrupted")
            stop(emit, current)
            self.wait(0)
            self.traffic.check("final", fresh=False, existing=False)
            require(
                not any(self.traffic.attempt(H, NEXT))
                and not self.traffic.reverse(H, NEXT),
                "second session survived stop",
            )


def main():
    require(os.getpid() == 1, "disposable guest only")
    sys.path.insert(0, "/work/installed/usr/lib/lanrith")
    data = load("evidence.json")
    manifests = load("translators.json")
    k.OWNER = data["owner_revision"]
    site = k.site()
    site["topology"] = data["topology"] | {
        "ports": [
            {"nas_id": "wired-switch", "attachment": "camera", "networks": ["devices"]}
        ]
    }
    with topology() as peers, ExitStack() as stack:
        tun.attachments(peers, data["topology"]["networks"], manifests)
        for index, item in enumerate(manifests):
            stack.enter_context(tun.translator(item, index))
        traffic = Traffic(peers, data)
        run(
            "nft",
            "-f",
            "-",
            input=(ROOT / "disabled.nft").read_text() + traffic.monitor,
        )
        traffic.check("disabled", fresh=False)
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": site},
            ROOT / "extension.nft",
            "flush ruleset\n" + (ROOT / "owner.nft").read_text() + traffic.monitor,
            data["interfaces"],
        )
        k.initialize()
        Trial(traffic, data).run()
        run(k.PREFIX + "recover", "verify")
        traffic.check("disabled-again", fresh=False)
    print("T04 continuous NAT64 session retirement passed", flush=True)
