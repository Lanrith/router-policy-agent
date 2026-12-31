"""Run real TAYGA between two independently tracked address families."""

import ipaddress
import json
import os
import socket
import subprocess
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from qualification import kernel as k
from qualification.network import ask, endpoint, ip, probe, require, run, topology

BOUNDARY = """
 chain r3_transit { }
 chain fixture_dnat {
  type nat hook prerouting priority dstnat; policy accept;
  ip daddr 203.0.113.60 tcp dport 8443 counter dnat ip to 10.129.0.2:443
  ip daddr 203.0.113.60 udp dport 9001 counter dnat ip to 10.129.0.2:9001
 }
 chain fixture_snat {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "lan1" ip saddr 10.128.0.2 counter snat ip to 198.51.100.1
 }
 chain tp_transit {
  iifname "nat64" ip saddr 10.128.0.2 counter ct mark set 0x4c520003 accept
  oifname "nat64" ip daddr 10.128.0.2 ct mark 0x4c520003 counter accept
  iifname "nat46" ip6 saddr fd46::/96 ip6 daddr fd00:2::2 counter ct mark set 0x4c520003 accept
  oifname "nat46" ip6 daddr fd46::/96 ip6 saddr fd00:2::2 counter ct mark 0x4c520003 accept
 }
"""
VETO = """
  iifname { "nat64", "nat46" } udp dport 9003 counter drop
  oifname { "nat64", "nat46" } udp dport 9002 counter drop
"""
BASE = (
    k.BASE.replace(" chain r3_fallback", BOUNDARY + " chain r3_fallback")
    .replace(
        "  goto tp_access", "  jump r3_transit\n  jump tp_transit\n  goto tp_access"
    )
    .replace("  udp dport 9002 drop", VETO)
)


def project(routes):
    routes["mappings"] = [
        m | {"index": socket.if_nametoindex(m["interface"])}
        for m in json.loads(Path("/work/relays.json").read_bytes())
    ]


@contextmanager
def translator(mapping):
    name = mapping["interface"]
    address = mapping["ipv4"][:-1] + "1"
    path = Path("/run", name + ".conf")
    path.write_text(
        f"tun-device {name}\nipv4-addr {address}\nipv6-addr fd00:ff{name[-2:]}::1\n"
        f"prefix {mapping['prefix']}\nmap {mapping['ipv4']} {mapping['ipv6']}\nudp-cksum-mode calc\n"
    )
    ip("tuntap", "add", "dev", name, "mode", "tun", "user", "nobody")
    ip("link", "set", name, "up")
    ip("route", "add", mapping["ipv4"] + "/32", "dev", name)
    ip("-6", "route", "add", mapping["prefix"], "dev", name)
    process = subprocess.Popen(
        [
            "/usr/lib/lanrith/tayga-internal",
            "-d",
            "--config",
            str(path),
            "--user",
            "nobody",
            "--group",
            "nogroup",
        ]
    )
    try:
        time.sleep(0.1)
        require(process.poll() is None, ("translator failed", name))
        yield
    finally:
        process.terminate()
        process.wait(timeout=4)


def target(version):
    if version == 4:
        return "10.129.0.2"
    return str(
        ipaddress.IPv6Address("fd64::") + int(ipaddress.IPv4Address(endpoint(1, 4)))
    )


def exercise(peers, client, start):
    server = 10 - client
    alias = target(client)

    def packet(port, ok, sequence):
        probe(peers, 0, client, port, ok, 0.24, 36000 + sequence + client * 100, alias)

    def publish(i, *grants):
        result = k.publish(start + i, list(grants), project)
        print(
            "TUN",
            client,
            i,
            "entries",
            result["entries"],
            "unsupported",
            result["unsupported"],
            flush=True,
        )

    # Both legs have an independent static control, even with an empty bank.
    packet(9000, False, 0)
    request = k.grant(0, client, peer={"host": endpoint(1, server)})
    publish(0, request)
    packet(9000, True, 1)
    packet(9002, False, 2)
    packet(9003, False, 3)
    response = k.grant(1, server, "to_device", peer={"cidr": k.prefix(0, client)})
    publish(1, response)
    packet(9000, True, 4)
    publish(2, response, request)
    packet(9000, True, 5)
    publish(3)
    packet(9000, False, 5)
    tcp = k.grant(0, client, service={"tcp": [{"from": 443, "to": 443}]})
    publish(4, tcp)
    packet(443, True, 6)
    if client == 4:
        probe(peers, 0, 4, 8443, True, 0.3, 38910, "203.0.113.60", delivered_port=443)
    publish(5)
    packet(443, False, 6)
    if client == 4:
        probe(peers, 0, 4, 8443, False, 0.3, 38910, "203.0.113.60", delivered_port=443)
    protocol = {"icmp": [8]} if server == 4 else {"icmpv6": [128]}
    publish(6, k.grant(0, client, service=protocol))
    require(ask(peers[0], "ping", client, alias, 41400 + client), ("echo", client))
    publish(7)
    require(
        not ask(peers[0], "ping", client, alias, 41400 + client),
        ("echo withdrawal", client),
    )


def main():
    require(os.getpid() == 1, "Requires disposable guest TUN devices")
    with topology() as peers, ExitStack() as stack:
        for mapping in json.loads(Path("/work/relays.json").read_bytes()):
            stack.enter_context(translator(mapping))
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": k.site()},
            "/work/tunnel.nft",
            BASE,
        )
        k.initialize()
        for version in (4, 6):
            probe(peers, 0, version, 9000, False, 0.3, 35000 + version, target(version))
        try:
            with k.daemon("helper", "serve", k.SOCK):
                exercise(peers, 6, 1)
                exercise(peers, 4, 10)
                for name in ("fixture_dnat", "fixture_snat", "tp_access"):
                    rows = json.loads(
                        run("nft", "-j", "list", "chain", "inet", "lanrith", name)
                    )
                    counts = [
                        expr["counter"]["packets"]
                        for row in rows["nftables"]
                        for expr in row.get("rule", {}).get("expr", [])
                        if "counter" in expr
                    ]
                    require(
                        counts and all(counts),
                        ("unexercised translation", name, counts),
                    )
                    print(json.dumps({"chain": name, "packets": counts}), flush=True)
                tcp = k.grant(0, 4, service={"tcp": [{"from": 8443, "to": 8443}]})
                k.publish(18, [tcp], project)
                probe(
                    peers,
                    0,
                    4,
                    8443,
                    False,
                    0.3,
                    38911,
                    "203.0.113.60",
                    delivered_port=443,
                )
        except BaseException:
            for chain in ("tp_transit", "tp_access"):
                print(run("nft", "list", "chain", "inet", "lanrith", chain), flush=True)
            print(run("conntrack", "-L"), flush=True)
            raise
        for version in (4, 6):
            probe(peers, 0, version, 9000, False, 0.3, 34500 + version, target(version))
    print("T07 TAYGA NAT64 and NAT46 passed", flush=True)
