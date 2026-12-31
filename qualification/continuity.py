"""Check continuous delivery during unrelated, back-to-back policy changes."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from qualification import kernel as k
from qualification.network import ask, require, topology


def watch(peers, ready, stop):
    count = 0
    longest = 0
    while not stop.is_set():
        start = time.monotonic_ns()
        token, replies = ask(peers[1], "probe", 4, 9000, 0.18, 45678)
        delivered = ask(peers[0], "delivery", token)
        end = time.monotonic_ns()
        longest = max(longest, end - start)
        require(
            set(delivered) == set(replies) == {9000, 9001},
            ("independent service", token, delivered, replies, start, end),
        )
        count += 1
        ready.set()
    return count, longest


def changes(peers, updates, first=1):
    ready = threading.Event()
    stop = threading.Event()
    stable_service = {"udp": [{"from": 9000, "to": 9000}]}
    k.publish(first, [k.grant(1, service=stable_service)])
    with ThreadPoolExecutor(max_workers=1) as workers:
        sending = workers.submit(watch, peers, ready, stop)
        try:
            require(ready.wait(timeout=2), "initial dynamic and static probes")
            for number in range(first + 1, first + updates + 1):
                unrelated = [k.grant(0, 6), k.grant(0, 4)] if number % 2 else []
                k.publish(number, [k.grant(1, service=stable_service), *unrelated])
                if sending.done():
                    break
        finally:
            stop.set()
        count, longest = sending.result(timeout=2)
    require(count >= updates, ("too few concurrent probes", count))
    print(
        json.dumps(
            {
                "test": "T05",
                "step": "bank_continuity",
                "updates": updates,
                "controls": count,
                "allowed": count,
                "max_probe_ns": longest,
            }
        ),
        flush=True,
    )


def main(updates=64):
    with topology() as peers:
        k.provision({"schema": 1, "mode": "enforce", "installation": k.site()})
        k.initialize()
        with k.daemon("helper", "serve", k.SOCK):
            changes(peers, updates)
