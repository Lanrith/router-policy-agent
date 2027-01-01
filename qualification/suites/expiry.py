"""Observe timers and continuous traffic during repeated kernel publications."""

import ctypes
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import kernel as k
from .network import ask, measurement, require

MARGIN_MS = 50
PORTS = ((4, 9011), (6, 9000))


def elapsed_ms():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


class TimerReader:
    """Bracket the read itself without cold-starting a process for each timer."""

    def __init__(self):
        self.lib = ctypes.CDLL("libnftables.so.1")
        pointer = ctypes.c_void_p
        for name, arguments, result in (
            ("nft_ctx_new", [ctypes.c_uint32], pointer),
            ("nft_ctx_free", [pointer], None),
            ("nft_ctx_buffer_output", [pointer], ctypes.c_int),
            ("nft_ctx_buffer_error", [pointer], ctypes.c_int),
            ("nft_ctx_get_output_buffer", [pointer], ctypes.c_char_p),
            ("nft_run_cmd_from_buffer", [pointer, ctypes.c_char_p], ctypes.c_int),
        ):
            function = getattr(self.lib, name)
            function.argtypes = arguments
            function.restype = result

    def read(self, bank, name, kind):
        require(
            bank in ("a", "b")
            and (
                (kind == "set" and name in ("gate", "window"))
                or (
                    kind == "map"
                    and name in ("open_from4", "match_from4", "open_to6", "match_to6")
                )
            ),
            "unknown test timer",
        )
        command = f"list {kind} inet lanrith r3_{bank}_{name}\n".encode("ascii")
        # A fresh context prevents a previous answer or cached object from
        # satisfying a later read. Keep vendor diagnostics out of the console.
        ctx = self.lib.nft_ctx_new(0)
        require(ctx, "observer context")
        try:
            require(
                self.lib.nft_ctx_buffer_output(ctx) == 0
                and self.lib.nft_ctx_buffer_error(ctx) == 0,
                "observer buffers",
            )
            require(self.lib.nft_run_cmd_from_buffer(ctx, command) == 0, "timer read")
            raw = self.lib.nft_ctx_get_output_buffer(ctx)
            require(raw and len(raw) <= 65536, "timer output")
            return raw.decode("ascii")
        finally:
            self.lib.nft_ctx_free(ctx)


def remaining(reader, bank, name, kind="map"):
    # Debian's JSON renderer rounds subsecond remainders to zero.
    # Parse only the time fields from the default rendering. These test
    # objects never exceed one minute and must have an expiry on each key.
    report = reader.read(bank, name, kind)
    values = []
    for field in re.findall(r"\bexpires\s+(\w+)", report):
        match = re.fullmatch(r"(?:(\d+)s)?(?:(\d+)ms)?", field)
        require(match is not None, "unsupported expiry format")
        seconds, millis = match.groups(default="0")
        values.append(int(seconds) * 1000 + int(millis))
    require(("elements =" in report) == bool(values), "missing timed element")
    return values


def active_bank(reader):
    active = [bank for bank in "ab" if remaining(reader, bank, "gate", "set")]
    require(len(active) == 1, "expected exactly one active gate")
    return active[0]


def inspect(cutoff):
    """Prove the original evidence cutoff outlasts the initial guard."""
    reader = TimerReader()
    bank = active_bank(reader)
    for side in ("from4", "to6"):
        for role in ("open", "match"):
            start = elapsed_ms()
            values = sorted(remaining(reader, bank, f"{role}_{side}"))
            finish = elapsed_ms()
            require(
                len(values) == (2 if side == "to6" else 1),
                ("ambiguous timer count", role, side, len(values), cutoff - finish),
            )
            if side == "to6":
                require(start + values[-1] > cutoff + 5_000, "premature sibling expiry")
            measurement(
                test="T05",
                step="timer",
                side=side,
                role=role,
                read_ms=finish - start,
                earliest_ms_before=cutoff - (start + values[0]),
                latest_ms_before=cutoff - (finish + values[0]),
            )
            require(
                cutoff - 3 * MARGIN_MS <= start + values[0]
                and finish + values[0] <= cutoff,
                "kernel permission outside its conservative expiry window",
            )
    windows = remaining(reader, bank, "window", "set")
    require(
        len(windows) == 1 and elapsed_ms() + windows[0] < cutoff - 3 * MARGIN_MS,
        "independent initial window missing",
    )


def exchange(peers, family, port, source, timeout):
    start = elapsed_ms()
    token, replies = ask(peers[0], "probe", family, port, timeout, source)
    finish = elapsed_ms()
    received = ask(peers[1], "delivery", token)
    require(9001 in received and 9001 in replies, "missing simultaneous control")
    return start, finish, port in received, port in replies


def exercise(peers, first, withdrawal_ms):
    """Both test flows carry data and replies on the same sockets throughout."""
    now = k.now()
    duration = withdrawal_ms + 900
    cutoff = now["boot_ms"] + duration
    grants = [
        k.grant(0, 4, service={"tcp": [{"from": 9011, "to": 9011}]}),
        k.grant(1, 6, "to_device", {"udp": [{"from": 9000, "to": 9000}]}),
    ]
    for grant in grants:
        grant.update(expires_boot_ms=cutoff, expires_ms=now["utc_ms"] + duration)
    stable = k.grant(1, 6, "to_device", service={"udp": [{"from": 9003, "to": 9003}]})
    updates = 0
    inspection = None
    final = False
    last = {port: 0 for _, port in PORTS}
    controls = 0
    misses = {port: 0 for _, port in PORTS}
    # Keep exercising both sockets while an independent observer reads
    # the initial bank. Sequential command startup can obscure the boundary
    # on an instruction-counted guest.
    with ThreadPoolExecutor(max_workers=1) as worker:
        while min(misses.values()) < 2:
            current = elapsed_ms()
            require(current < cutoff + withdrawal_ms, "expiry sample window exhausted")
            if (
                not final
                and current >= now["boot_ms"] + 400 * updates
                and (inspection is None or inspection.done())
            ):
                if inspection:
                    inspection.result()
                k.publish(first + updates, [*grants, stable])
                updates += 1
                if inspection is None:
                    inspection = worker.submit(inspect, cutoff)
                final = current >= cutoff - 800
            for family, port in PORTS:
                start, finish, delivered, replied = exchange(
                    peers, family, port, 47201, 0.08
                )
                controls += 1
                if finish < cutoff - 3 * MARGIN_MS:
                    require(delivered and replied, "premature expiry")
                if delivered or replied:
                    require(finish < cutoff, "delivery at or after the evidence cutoff")
                    if delivered and replied:
                        last[port] = finish
                if start >= cutoff:
                    misses[port] += 1
            _, _, delivered, replied = exchange(peers, 6, 9003, 47202, 0.1)
            controls += 1
            require(delivered and replied, "independent dynamic permission interrupted")
            time.sleep(0.018)

    require(final and updates >= 2, "missing measured renewal")
    # No renewals occur from the boundary onward. A still-live final
    # window and a surviving sibling rule isolate the element deadline.
    reader = TimerReader()
    checked = active_bank(reader)
    require(remaining(reader, checked, "window", "set"), "guard masked evidence expiry")
    require(
        min(last.values()) >= cutoff - 350,
        ("no busy flow near cutoff", [cutoff - value for value in last.values()]),
    )
    for family, port in PORTS:
        _, _, delivered, replied = exchange(peers, family, port, 47203, 0.1)
        require(not delivered and not replied, "new exchange after expiry")
        controls += 1
    require(
        remaining(reader, checked, "gate", "set"), "earlier guard masked the cutoff"
    )
    for side in ("from4", "to6"):
        for role in ("open", "match"):
            survivors = remaining(reader, checked, f"{role}_{side}")
            require(
                len(survivors) == int(side == "to6"),
                "expired entry survived or sibling removed",
            )
    measurement(
        test="T05",
        step="busy_expiry",
        withdrawal_ms=withdrawal_ms,
        tcp_last_before_ms=cutoff - last[9011],
        udp_last_before_ms=cutoff - last[9000],
        controls=controls,
        updates=updates,
    )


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


def check_continuity(peers, updates, first=1):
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
    measurement(
        test="T05",
        step="bank_continuity",
        updates=updates,
        controls=count,
        allowed=count,
        max_probe_ns=longest,
    )
