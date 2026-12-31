"""Two independent qualified devices in the disposable provider router."""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event

from qualification import kernel as k
from qualification import service
from qualification.network import ask, endpoint, mac, require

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
        print(
            json.dumps(
                {
                    "failed_control": {
                        "static_request": 9001 in received,
                        "static_reply": 9001 in replies,
                        "expected": expected,
                        "service_request": SERVICE in received,
                        "service_reply": SERVICE in replies,
                    }
                }
            ),
            flush=True,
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
        print(
            json.dumps(
                {
                    "test": "T05",
                    "step": name,
                    "continuous": stable,
                    "samples": probes,
                    "independent_checks": self.independent - start + 1,
                    "last_prior": last,
                    "first_matching": match,
                    "read_complete_ms": completed,
                    "inspected_ms": state["inspection_ms"],
                }
            ),
            flush=True,
        )
        return state
