"""Real owner DNAT, return tuples, hairpin source NAT and WAN classification."""

import json
import socket

from qualification import kernel as k
from qualification.network import ask, mac, ip, endpoint, probe, require, run, topology

PUBLIC = "203.0.113.44"
WAN = "lan1"
HOME = "lan2"
INTERFACES = [*k.LINKS, HOME]
NAT = """
 chain fixture_in {
  type nat hook prerouting priority dstnat; policy accept;
  ip daddr 203.0.113.44 tcp dport { 8443, 8444 } counter dnat ip to 192.0.2.2:443
  ip daddr 203.0.113.44 tcp dport 8445 counter dnat ip to 192.0.2.2:444
  ip daddr 203.0.113.44 udp dport 9001 counter dnat ip to 192.0.2.2:9001
 }
 chain fixture_out {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "lan2" oifname "lan0" ct status dnat counter snat ip to 192.0.2.1
  iifname "lan0" oifname "lan1" ip saddr 192.0.2.2 counter snat ip to 198.51.100.1
 }
"""
VETOES = """
  ct original ip daddr 203.0.113.44 ct original proto-dst 8444 counter drop
  ip daddr 192.0.2.2 tcp dport 444 counter drop
"""
BASE = k.BASE.replace(" chain r3_fallback", NAT + " chain r3_fallback").replace(
    "  jump r3_fallback", VETOES + "  jump r3_fallback"
)


def project(routes, online=True):
    routes["generation"] = 1 if online else 2
    routes["wan_online"] = online
    routes["interfaces"][HOME] = {
        "index": socket.if_nametoindex(HOME),
        "incarnation": 1,
    }
    for route in routes["routes"]:
        if route["interface"] == WAN:
            route["class"] = "internet"
    if not online:
        routes["routes"] = [r for r in routes["routes"] if r["interface"] != WAN]
    for version in (4, 6):
        routes["routes"].append(
            dict(
                interface=HOME,
                prefix=k.prefix(2, version),
                **{"class": {"network": HOME}},
            )
        )


def grant(port, peer="internet", version=4, direction="to_device"):
    return k.grant(0, version, direction, {"tcp": [{"from": port, "to": port}]}, peer)


def config():
    site = k.site()
    site["topology"]["networks"][0]["subnet_id"] = 22
    site["topology"]["networks"][1] = {
        "link": dict(k.link(1), network=HOME, interface=HOME, parent=HOME),
        "prefixes": [k.prefix(2, v) for v in (4, 6)],
    }
    return {"schema": 1, "mode": "enforce", "installation": site}


def check_mapping(peers, origin, port, ok, source):
    probe(
        peers,
        origin,
        4,
        port,
        ok,
        0.35,
        source,
        PUBLIC,
        destination=0,
        delivered_port=444 if port == 8445 else 443,
    )


def delegation(peers):
    # Keep both prefixes routable so that dynamic policy, not a broken
    # return route, has to prevent reuse of the former delegated address.
    networks = ["2001:db8:3700:16::", "2001:db8:4200:16::"]
    pools = ["2001:db8:3700::/56", "2001:db8:4200::/56"]
    grants = []
    for network in networks:
        target = network + "2"
        ask(
            peers[0], "ip", "-6", "addr", "add", target + "/64", "dev", "peer0", "nodad"
        )
        ask(peers[0], "listen", 6, target)
        ip("-6", "addr", "add", network + "1/64", "dev", "lan0", "nodad")
        ip(
            "-6",
            "neigh",
            "replace",
            target,
            "lladdr",
            mac(0),
            "nud",
            "permanent",
            "dev",
            "lan0",
        )
        item = k.grant(0, 6, direction="to_device", peer="internet")
        item["endpoint"]["address"] = target
        item["endpoint"]["location"]["network"]["prefix"] = network + "/64"
        grants.append(item)

    def selected(routes):
        project(routes)
        routes["generation"] = 100 + choice
        routes["delegations"] = [{"network": "lan0", "pool": pools[choice]}]
        routes["routes"].append(
            {
                "interface": "lan0",
                "prefix": networks[choice] + "/64",
                "class": {"network": "lan0"},
            }
        )

    for choice in range(2):
        k.publish(10 + choice, grants, selected)
        for idx, network in enumerate(networks):
            probe(peers, 1, 6, 9000, idx == choice, 0.22, 41200 + idx, network + "2")
    k.publish(12, grants, project)
    probe(peers, 1, 6, 9000, False, 0.22, 41201, networks[1] + "2")
    print("T07 GUA prefix replacement and offline withdrawal", flush=True)


def main():
    with topology(3) as peers:
        k.provision(config(), "/work/nat.nft", BASE, INTERFACES)
        k.initialize()
        check_mapping(peers, 1, 8443, False, 38000)
        with k.daemon("helper", "serve", k.SOCK):
            k.publish(1, [grant(8443)], project)
            check_mapping(peers, 1, 8443, False, 38001)
            k.publish(2, [grant(443), grant(444)], project)
            check_mapping(peers, 1, 8443, True, 38002)
            check_mapping(peers, 1, 8444, False, 38003)
            check_mapping(peers, 1, 8445, False, 38004)
            check_mapping(peers, 2, 8443, False, 38005)
            internal = grant(443, {"network": HOME})
            k.publish(3, [internal], project)
            check_mapping(peers, 1, 8443, False, 38002)
            check_mapping(peers, 2, 8443, True, 38006)
            k.publish(4, [internal, grant(443)], lambda r: project(r, False))
            check_mapping(peers, 2, 8443, True, 38006)
            check_mapping(peers, 2, 8443, True, 38007)
            check_mapping(peers, 1, 8443, False, 38008)
            k.publish(5, [grant(443, direction="from_device")], project)
            probe(peers, 0, 4, 443, True, 0.35, 38009)
            check_mapping(peers, 1, 8443, False, 38010)
            for step, peer in enumerate(
                ({"host": endpoint(1, 6)}, {"cidr": "fd00:2::/64"}, "internet")
            ):
                k.publish(6 + step, [grant(443, peer, 6)], project)
                probe(peers, 1, 6, 443, True, 0.35, 38011 + step)
            k.publish(9, [], project)
            probe(peers, 1, 6, 443, False, 0.35, 38013)
            delegation(peers)
            for chain in ("fixture_in", "fixture_out", "tp_access"):
                rules = json.loads(
                    run("nft", "-j", "list", "chain", "inet", "lanrith", chain)
                )
                seen = [
                    expr["counter"]["packets"]
                    for item in rules["nftables"]
                    for expr in item.get("rule", {}).get("expr", [])
                    if "counter" in expr
                ]
                require(seen and all(seen), (chain, seen))
                print(json.dumps({"chain": chain, "packets": seen}), flush=True)
    print(
        "T07 DNAT, static vetoes, hairpin, source NAT and IPv6 ingress passed",
        flush=True,
    )
