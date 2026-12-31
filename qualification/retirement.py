"""T09. Inspect conntrack identities without deleting a single connection."""

import json
import re
import subprocess

from qualification import kernel as k
from qualification.network import probe, require, run, topology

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


def main():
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
