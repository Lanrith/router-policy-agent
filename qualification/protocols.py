"""T06. Native protocol exchanges, independent echo controls and idle retirement."""

import hashlib
import json
import time

from qualification import kernel as k
from qualification.network import ask, endpoint, probe, require, run, topology

PORTS = {"sctp": 9200, "portless": 253, "large": 9000, "extension": 9000}
UDP = {"udp": [{"from": 9000, "to": 9000}]}


class Traffic:
    def __init__(self, peers):
        self.peers = peers
        self.step = 0
        self.source = 49000

    def call(self, index, operation, version, token="", port=0):
        return ask(
            self.peers[index],
            "transport",
            operation,
            version,
            endpoint(index, version),
            endpoint(1 - index, version),
            token,
            port,
        )

    def install(self, version, service):
        self.step += 1
        return k.publish(
            self.step, [] if service is None else [k.grant(0, version, service=service)]
        )

    def test(self, version, operation, expected, index=0):
        self.source += 1
        token = f"experiment-{self.source}"
        start = time.monotonic_ns()
        result = self.call(index, operation, version, token, self.source)
        # Each experiment has an independent static service on the same path.
        probe(self.peers, index, version, 9010, True, 0.35)
        if operation == "large":
            token = token.ljust(4096, "0")
        if operation in PORTS:
            arrived = ask(self.peers[1 - index], "delivery", token)
            observed = PORTS[operation] in arrived
            require(
                observed == expected,
                ("transport delivery", version, index, operation, expected, arrived),
            )
        if operation != "portless":
            require(
                result == expected,
                ("transport response", version, index, operation, expected, result),
            )
        else:
            require(result, "portless send")
        print(
            json.dumps(
                {
                    "protocol_test": operation,
                    "source": index,
                    "family": version,
                    "expected": expected,
                    "sequence": self.source,
                    "elapsed_ns": time.monotonic_ns() - start,
                }
            ),
            flush=True,
        )

    def reverse(self, expected):
        self.source += 1
        token = f"reply-{self.source}"
        self.call(1, "reverse", 4, token, 48484)
        require(
            self.call(0, "receive", 4, token, 48484) == expected,
            ("reverse udp", expected),
        )
        probe(self.peers, 1, 4, 9010, True)

    def idle(self):
        self.install(4, UDP)
        probe(self.peers, 0, 4, 9000, True, source=48484)
        self.reverse(True)
        # Renew the policy but keep the UDP exchange completely idle.
        start = time.monotonic()
        while time.monotonic() - start < 30.1:
            time.sleep(0.65)
            self.install(4, UDP)
        self.reverse(False)
        probe(self.peers, 0, 4, 9000, True, source=48484)
        self.install(4, None)
        self.reverse(False)
        print(
            "T06 reverse UDP before and after 30-second idle expiry and retirement passed",
            flush=True,
        )


def main():
    with topology() as peers:
        t = Traffic(peers)
        for version in (4, 6):
            for index in (0, 1):
                require(t.call(index, "configure", version), "listener")
        k.provision({"schema": 1, "mode": "enforce", "installation": k.site()})
        k.initialize()
        with k.daemon("helper", "serve", k.SOCK):
            for enabled in ("on", "off"):
                for link in k.LINKS:
                    run(
                        "ethtool",
                        "-K",
                        link,
                        "gro",
                        enabled,
                        "gso",
                        enabled,
                        "tso",
                        enabled,
                    )
                    report = run("ethtool", "-k", link)
                    for feature in (
                        "generic-receive",
                        "generic-segmentation",
                        "tcp-segmentation",
                    ):
                        require(
                            f"{feature}-offload: {enabled}" in report,
                            ("offload", feature),
                        )
                    print(
                        json.dumps(
                            {
                                "offload": enabled,
                                "fixture": link,
                                "features_sha256": hashlib.sha256(
                                    report.encode()
                                ).hexdigest(),
                            }
                        ),
                        flush=True,
                    )
                for version in (4, 6):
                    for service in (None, UDP, "all"):
                        for op in (
                            "large",
                            "extension",
                            "sctp",
                            "unreachable",
                            "portless",
                        ):
                            if op == "extension" and version != 6:
                                continue
                            t.install(version, service)
                            t.test(
                                version,
                                op,
                                service == "all"
                                or (service == UDP and op in ("large", "extension")),
                            )
                        if service == "all":
                            t.test(version, "portless", False, 1)
                            t.test(version, "sctp", False, 1)
                            t.step += 1
                            k.publish(t.step, [k.grant(1, version, service="all")])
                            t.test(version, "portless", True, 1)
                            t.test(version, "portless", False, 0)
            t.idle()
    print("T06 transport checks passed", flush=True)
