"""Compare delivered traffic with the independent model across policy transitions."""

import hashlib
import json
import time
from contextlib import contextmanager
from itertools import count
from pathlib import Path

from . import kernel as k
from .network import ask, endpoint, ip, mac, measurement, probe, require, run, topology
from .oracle import Flow, Host, Lease, Rule, decide

H = Host(endpoint(0, 4), "home")
X = Host("192.0.2.3", "home")
M = Host("192.0.2.4", "home")
CAMERA = Host(endpoint(1, 4), "devices", "monitor")
SPARE = Host("198.51.100.3", "devices", "spare")
MONITOR = Lease(
    "monitor", "to_device", ("network", "home"), "tcp", ((443, 443),), (90_000,)
)
ALLOW_M = Rule("allow", M.address, CAMERA.address, "tcp", 443)
DENY_X = Rule("deny", X.address, CAMERA.address, "tcp", 443)
ALLOW_H = Rule("allow", H.address, CAMERA.address, "tcp", 443)
DENY_H = Rule("deny", H.address, CAMERA.address, "tcp", 443)


def aliases(peers):
    for host, index in [(X, 0), (M, 0), (SPARE, 1)]:
        ask(
            peers[index],
            "ip",
            "addr",
            "add",
            host.address + "/24",
            "dev",
            f"peer{index}",
        )
        ask(peers[index], "listen", 4, host.address)
        ip(
            "neigh",
            "replace",
            host.address,
            "lladdr",
            mac(index),
            "nud",
            "permanent",
            "dev",
            f"lan{index}",
        )


def fingerprint():
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    installed = json.loads(run(k.PREFIX + "profile", "inspect"))["kernel_sha256"]
    routes = ip("route", "show") + ip("-6", "route", "show")
    return {
        "boot": boot,
        "rules": installed,
        "routes": hashlib.sha256(routes.encode()).hexdigest(),
    }


def ruleset(lines, extra=""):
    # Only the isolated owner fixture changes the ordered program. No writer
    # operation is allowed to put a rule or chain into the kernel.
    statements = "\n".join("  " + line for line in lines)
    return (
        "flush ruleset\n" + k.BASE.replace("  udp dport 9002 drop", statements) + extra
    )


class Trial:
    def __init__(self, peers):
        self.peers = peers
        self.version = 0
        self.lease = ()
        self.ordered = ()
        self.attempt = 42000

    def check(self, source=H, destination=CAMERA, port=443, *, existing=None, **policy):
        self.attempt += 1
        flow = Flow(source, destination, "tcp", port)
        request, reply, basis = decide(
            flow,
            self.ordered,
            self.lease,
            fresh=existing is None,
            continuous=frozenset({"monitor"}),
            **policy,
        )
        measurement(stage=self.name, basis=basis, membership=bool(self.lease))
        client = existing or self.attempt
        probe(
            self.peers,
            0 if source.network == "home" else 1,
            4,
            port,
            request,
            0.12,
            client,
            destination.address,
            address=source.address,
            expected_reply=reply,
        )
        return client

    def control(self):
        # Same independent TCP connection through every owner revision.
        probe(self.peers, 0, 4, 9010, True, 0.3, 41320)

    def publish(self, enabled, *, wrong_mac=False):
        self.version += 1
        grants = []
        if enabled:
            grant = k.grant(1, 4, "to_device", {"tcp": [{"from": 443, "to": 443}]})
            if wrong_mac:
                grant["endpoint"]["location"]["network"]["mac"] = "02:00:00:00:00:ee"
            grants.append(grant)
        k.publish(self.version, grants)
        self.lease = (MONITOR,) if enabled and not wrong_mac else ()

    @contextmanager
    def owner(self, name, lines, ordered, extra="", *, baseline=True):
        self.name = name + "-disabled"
        self.lease = ()
        self.ordered = ordered
        base = ruleset(lines, extra)
        disabled = base.replace("  jump r3_fallback\n", "").replace(
            " chain r3_fallback { }\n", ""
        )
        run("nft", "-f", "-", input=disabled)
        self.control()
        if baseline:
            self.check()
        measurement(
            stage=self.name, owner_sha256=hashlib.sha256(disabled.encode()).hexdigest()
        )
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": k.site()}, base=base
        )
        if self.version == 0:
            k.initialize()
        self.name = name + "-empty"
        before = fingerprint()
        print(json.dumps({"stage": self.name, **before}), flush=True)
        with k.daemon("helper", "serve", k.SOCK):
            self.publish(False)
            self.control()
            if baseline:
                self.check()
            self.name = name
            yield
            self.control()
            require(fingerprint() == before, ("owner or route changed", name))
        run(k.PREFIX + "recover", "verify")


def main():
    with topology() as peers:
        aliases(peers)
        t = Trial(peers)
        with t.owner("fallback", [], ()):
            t.check(destination=SPARE)
            t.publish(True)
            for client in (H, X, M):
                t.check(client)
            t.check(port=444)
            t.check(destination=SPARE)
            t.check(CAMERA, H)
            t.publish(True, wrong_mac=True)
            t.check()
        print(
            "T01 exact camera delivery, wrong final MAC and reverse initiation passed",
            flush=True,
        )

        with t.owner("endpoint-union", [], ()):
            t.version = check_endpoint_union(peers, t.version)

        ordered = [
            "ip saddr 192.0.2.3 ip daddr 198.51.100.2 tcp dport 443 counter drop",
            "ip saddr 192.0.2.4 ip daddr 198.51.100.2 tcp dport 443 counter goto tp_owner",
        ]
        with t.owner("exceptions", ordered, (DENY_X, ALLOW_M)):
            t.publish(True)
            connection = t.check()
            t.check(X)
            independent = t.check(M)
            started = time.monotonic_ns()
            t.publish(False)
            t.check(existing=connection)
            require(time.monotonic_ns() - started < 2_000_000_000, "late withdrawal")
            t.check(M, existing=independent)
            t.publish(True)
            t.check()
            t.check(M, existing=independent)
        with t.owner(
            "catchall", [*ordered, "counter drop"], (DENY_X, ALLOW_M, Rule("deny"))
        ):
            t.publish(True)
            t.check()
            t.check(M, existing=independent)
            t.check(X)
        with t.owner("restored", ordered, (DENY_X, ALLOW_M)):
            t.publish(True)
            t.check()
            t.check(M, existing=independent)
            t.check(X)
        print(
            "T01 H withdrawn, X denied, M independent and explicit catch-all passed",
            flush=True,
        )

        allow = "ip saddr 192.0.2.2 ip daddr 198.51.100.2 tcp dport 443 counter goto tp_owner"
        deny = "ip saddr 192.0.2.2 ip daddr 198.51.100.2 tcp dport 443 counter drop"
        for name, lines, rules in [
            ("allow-first", [allow, deny], (ALLOW_H, DENY_H)),
            ("deny-first", [deny, allow], (DENY_H, ALLOW_H)),
        ]:
            with t.owner(name, lines, rules):
                t.publish(True)
                t.check()
        with t.owner("dynamic", [], ()):
            t.publish(True)
            covered = t.check()
        with t.owner("static-live", [allow], (ALLOW_H,)):
            t.check(existing=covered)
        with t.owner("dynamic-again", [], ()):
            t.publish(True)
            old = t.check()
        syn = "ip saddr 192.0.2.2 ip daddr 198.51.100.2 tcp dport 443 tcp flags & (syn | ack) == syn goto tp_owner"
        # Only connections originating under the SYN rule gain the
        # independent established shortcut. The dynamic flow never did.
        with t.owner(
            "syn-only",
            ["ct state established ct mark 0x4c520001 accept", syn],
            (Rule("allow", H.address, CAMERA.address, "tcp", 443, True),),
        ):
            t.check(existing=old)
            t.check()
        late = """table inet final_guard {
 chain later { type filter hook forward priority 40; policy accept;
  tcp dport 443 counter drop
 }
}
"""
        with t.owner("later-veto", [], (), late):
            t.publish(True)
            t.check(later_check=False)
            require(
                "counter packets 0 "
                not in run("nft", "list", "chain", "inet", "final_guard", "later"),
                "unexercised guard",
            )
        reply = """table inet final_guard {
 chain later { type filter hook forward priority 40; policy accept;
  ct direction reply udp sport 9000 counter reject with icmpx type admin-prohibited
 }
}
"""
        with t.owner("reply-veto", [], (), reply):
            t.version += 1
            k.publish(t.version, [k.grant()])
            expected = decide(
                Flow(Host(H.address, "home", "client"), CAMERA, "udp", 9000),
                leases=(
                    Lease(
                        "client",
                        "from_device",
                        ("network", "devices"),
                        "udp",
                        ((9000, 9004),),
                        (10000,),
                    ),
                ),
                reply_permitted=False,
            )
            probe(
                peers, 0, 4, 9000, expected[0], source=43200, expected_reply=expected[1]
            )
            require(
                "counter packets 0 "
                not in run("nft", "list", "chain", "inet", "final_guard", "later"),
                "reply did not reach the owner refusal",
            )
        limit = """table inet final_guard {
 chain later { type filter hook forward priority 40; policy accept;
  udp dport 9000 limit rate 1/minute burst 1 packets counter accept
  udp dport 9000 counter drop
 }
}
"""
        with t.owner("later-limit", [], (), limit):
            t.version += 1
            k.publish(t.version, [k.grant()])
            probe(peers, 0, 4, 9000, True, source=43201)
            probe(peers, 0, 4, 9000, False, source=43202)
            require(
                "counter packets 0 "
                not in run("nft", "list", "chain", "inet", "final_guard", "later"),
                "rate limit did not exercise both decisions",
            )
        print("T01 first match, later veto and static takeover passed", flush=True)
    print("differential checks passed", flush=True)


SENDER = "sender"
RECEIVER = "receiver"
BOTH = (SENDER, RECEIVER)
PORTS = (443, 444)


def boot_ms():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def grants(family, deadlines):
    # Construct the submitted records separately from the expected decisions.
    roles = {
        SENDER: k.grant(
            0,
            family,
            "from_device",
            {"tcp": [{"from": 443, "to": 444}]},
            {"host": endpoint(1, family)},
            "a",
        ),
        RECEIVER: k.grant(
            1,
            family,
            "to_device",
            {"tcp": [{"from": 443, "to": 443}]},
            {"network": k.LINKS[0]},
            "b",
        ),
    }
    for role, grant in roles.items():
        grant.update(
            expires_boot_ms=deadlines[role]["boot_ms"],
            expires_ms=deadlines[role]["utc_ms"],
        )
    return roles


def expected(family, enrolled, deadlines, port, existing):
    # A withdrawn account is still a routable peer of the surviving device.
    left = Host(endpoint(0, family), "clients", SENDER if SENDER in enrolled else "")
    right = Host(
        endpoint(1, family), "servers", RECEIVER if RECEIVER in enrolled else ""
    )
    leases = (
        Lease(
            SENDER,
            "from_device",
            ("host", right.address),
            "tcp",
            ((443, 444),),
            (deadlines[SENDER]["boot_ms"],),
        ),
        Lease(
            RECEIVER,
            "to_device",
            ("network", "clients"),
            "tcp",
            ((443, 443),),
            (deadlines[RECEIVER]["boot_ms"],),
        ),
    )
    # The two sockets opened while both grants were active. Only the sender
    # ever covered the second port.
    continuous = frozenset(BOTH if port == 443 else (SENDER,))
    return decide(
        Flow(left, right, "tcp", port),
        leases=leases,
        now=boot_ms(),
        fresh=not existing,
        continuous=continuous,
    )[:2]


def scenario(peers, family, sources, control, last, removed, survivor):
    stats = {"fresh": 0, "existing": 0, "controls": 0}
    streams = {}

    def timeline(duration):
        start = k.now()
        return {
            role: {name: value + delay for name, value in start.items()}
            for role, delay in [
                (removed, duration),
                (survivor, 50_000),
            ]
        }

    def observe(roles, *, open_pair=False, publish=True):
        nonlocal last
        if publish:
            items = grants(family, deadlines)
            last += 1
            k.publish(last, [items[role] for role in roles])
        # Keep the same static connection and a simultaneous UDP
        # control for each independent request and return verdict.
        probe(peers, 0, family, 9010, True, 0.12, control)
        stats["controls"] += 1
        for existing in (True, False) if streams else (False,):
            for port in PORTS:
                source = streams[port] if existing else next(sources)
                ok, reply = expected(family, roles, deadlines, port, existing)
                probe(
                    peers,
                    0,
                    family,
                    port,
                    ok,
                    0.1,
                    source,
                    expected_reply=reply,
                )
                stats["existing" if existing else "fresh"] += 1
                if open_pair:
                    require(ok and reply and not existing, "missing initial pair")
                    streams[port] = source

    trial = {"test": "T02", "family": family, "removed_first": removed}
    print(json.dumps(trial | {"step": "union_start"}), flush=True)
    deadlines = timeline(20_000)
    observe(())
    observe((removed,))
    observe(BOTH, open_pair=True)
    probe(peers, 1, family, 443, False, 0.1, next(sources))
    observe(BOTH[::-1] + BOTH)
    observe((survivor,))
    observe(())

    # Let only the shorter real kernel timers expire. Check the
    # existing streams before the independent two-second guard
    # could withdraw both. No renewal or new snapshot intervenes.
    streams.clear()
    deadlines = timeline(850)
    observe(BOTH, open_pair=True)
    cutoff = deadlines[removed]["boot_ms"]
    stats["before_ms"] = cutoff - boot_ms()
    require(stats["before_ms"] > 150, "initial pair too late")
    time.sleep(max(0, cutoff + 10 - boot_ms()) / 1000)
    stats["after_ms"] = boot_ms() - cutoff
    require(stats["after_ms"] >= 0, "initial deadline still pending")
    observe(BOTH, publish=False)
    stats["finish_ms"] = boot_ms() - cutoff
    require(stats["finish_ms"] < 750, "ambiguous guard expiry")
    observe((survivor,))
    observe(())
    print(json.dumps(trial | {"step": "endpoint_union"} | stats), flush=True)
    return last


def check_endpoint_union(peers, last):
    sources = count(23000)
    for family in (4, 6):
        control = next(sources)
        for order in (BOTH, BOTH[::-1]):
            last = scenario(peers, family, sources, control, last, *order)
    return last
