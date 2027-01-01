"""T02. Compare overlapping sender and receiver permissions on live TCP flows."""

import json
import time
from itertools import count

from qualification import kernel as k
from qualification.network import endpoint, probe, require
from qualification.oracle import Flow, Host, Lease, decide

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


def exercise(peers, last):
    sources = count(23000)
    for family in (4, 6):
        control = next(sources)
        for order in (BOTH, BOTH[::-1]):
            last = scenario(peers, family, sources, control, last, *order)
    return last
