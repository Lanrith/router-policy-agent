"""Exercise protocol handling and retention of independent connections."""

import hashlib
import json
import re
import subprocess
import time

from . import kernel as k
from .network import ask, endpoint, measurement, probe, require, run, topology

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
        measurement(
            protocol_test=operation,
            source=index,
            family=version,
            expected=expected,
            sequence=self.source,
            elapsed_ns=time.monotonic_ns() - start,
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
                    measurement(
                        offload=enabled,
                        fixture=link,
                        features_sha256=hashlib.sha256(report.encode()).hexdigest(),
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


OWNER = 0x4C520001
TRANSIT = 0x4C520003
ZONES = """ chain zones {
  type filter hook prerouting priority raw; policy accept;
  udp dport 9003 ct zone set 7
  udp sport 9003 ct zone set 7
 }
"""
ORDINARY = """  udp dport 9003 goto tp_owner
  udp dport 9004 ct mark set 0x4c520003 accept
  tcp dport 443 accept
  ct direction reply tcp sport 443 ct mark 0 accept
  ct direction reply udp sport 9004 ct mark 0x4c520003 accept
"""
BASE = k.BASE.replace(" chain r3_fallback", ZONES + " chain r3_fallback").replace(
    "  jump r3_fallback", ORDINARY + "  jump r3_fallback"
)
# Client, service, fixed client port, conntrack zone, independent mark
ORDINARY_FLOWS = [
    (0, 9010, 47110, 0, OWNER),
    (1, 9010, 47111, 0, OWNER),
    (0, 443, 47112, 0, 0),
    (1, 443, 47113, 0, 0),
    (0, 9003, 47114, 7, OWNER),
    (0, 9004, 47115, 0, TRANSIT),
]


def entries():
    rows = subprocess.run(
        ["conntrack", "-L", "-f", "ipv4", "-o", "extended,id"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    result = {}
    for row in rows.splitlines():
        fields = {}
        for name, value in re.findall(r"\b([a-z]+)=([0-9.]+)", row):
            fields.setdefault(name, value)
        if "sport" not in fields:
            continue
        source = int(fields["sport"])
        if source not in {f[2] for f in ORDINARY_FLOWS} | {47120, 47121, 47122}:
            continue
        require(source not in result, ("ambiguous test entry", source))
        result[source] = (
            int(fields["id"]),
            int(fields.get("zone", 0)),
            int(fields["mark"]),
            int(fields["dport"]),
        )
    return result


def controls(peers, expected=None):
    for origin, port, source, _, _ in ORDINARY_FLOWS:
        probe(peers, origin, 4, port, True, 0.25, source)
    current = entries()
    snapshot = {}
    for _, port, source, zone, mark in ORDINARY_FLOWS:
        require(
            source in current and current[source][1:] == (zone, mark, port),
            ("missing independent state", source, current),
        )
        snapshot[source] = current[source]
    print(json.dumps({"conntrack": snapshot}), flush=True)
    if expected is not None:
        require(snapshot == expected, ("foreign state replaced", snapshot, expected))
    return snapshot


def grants(episode):
    return [
        k.grant(0, 4, service={proto: [{"from": port, "to": port}]}, episode=episode)
        for proto, port in (("tcp", 9011), ("udp", 9000))
    ]


def retirement():
    """Check connection ownership without modifying independent entries."""
    with topology() as peers:
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": k.site()},
            extension="/work/small-limit.nft",
            base=BASE,
        )
        k.initialize()
        foreign = controls(peers)
        with k.daemon("helper", "serve", k.SOCK):
            k.publish(1, grants("d"))
            probe(peers, 0, 4, 9011, True, 0.25, 47120)
            probe(peers, 0, 4, 9000, True, 0.25, 47121)
            dynamic = entries()
            for source in (47120, 47121):
                require(dynamic[source][2] >> 28 == 10, "missing dynamic mark")
            controls(peers, foreign)
            k.publish(2, [])
            probe(peers, 0, 4, 9011, False, 0.12, 47120)
            probe(peers, 0, 4, 9000, False, 0.12, 47121)
            controls(peers, foreign)
            v6 = k.grant(0, 6, service={"udp": [{"from": 9000, "to": 9000}]})
            k.publish(3, [*grants("e"), v6])
            probe(peers, 0, 4, 9011, False, 0.12, 47120)
            probe(peers, 0, 4, 9011, True, 0.25, 47122)
            probe(peers, 0, 4, 9000, True, 0.25, 47121)
            require(
                entries()[47121][2] != dynamic[47121][2],
                "UDP inherited retired authority",
            )
            # The two earlier connections and a new TCP flow now fill
            # the shared cap. New dynamic attempts in both families must
            # fail while previous exchanges and new owner traffic survive.
            probe(peers, 0, 6, 9000, False, 0.12, 47123)
            probe(peers, 0, 4, 9000, False, 0.12, 47124)
            probe(peers, 0, 4, 9011, True, 0.25, 47122)
            probe(peers, 0, 4, 9000, True, 0.25, 47121)
            probe(peers, 0, 6, 9010, True, 0.25, 47125)
            controls(peers, foreign)
            print("T11 shared connection limit and ordinary reserve passed", flush=True)
        run(k.PREFIX + "recover", "verify")
        probe(peers, 0, 4, 9011, False, 0.12, 47122)
        controls(peers, foreign)
        with k.daemon("helper", "serve", k.SOCK):
            probe(peers, 0, 4, 9000, False, 0.12, 47121)
            controls(peers, foreign)
            k.publish(4, grants("f"))
            probe(peers, 0, 4, 9011, False, 0.12, 47122)
            run(k.PREFIX + "recover", "disable")
            controls(peers, foreign)
        disabled = BASE.replace("  jump r3_fallback\n", "").replace(
            " chain r3_fallback { }\n", ""
        )
        run("nft", "-f", "-", input="flush ruleset\n" + disabled)
        controls(peers, foreign)
        probe(peers, 0, 4, 9011, False, 0.12, 47122)
        probe(peers, 0, 4, 9000, False, 0.12, 47121)
    print(
        "T09 independent conntrack IDs, zones, address retirement and inert remnants passed",
        flush=True,
    )
