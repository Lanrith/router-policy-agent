"""Test native translation, hairpin routes and both TAYGA directions."""

import hashlib
import ipaddress
import json
import os
import pwd
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from . import kernel as k
from .network import ask, endpoint, ip, mac, probe, require, run, topology, vlan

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
TUN_BASE = (
    k.BASE.replace(" chain r3_fallback", BOUNDARY + " chain r3_fallback")
    .replace(
        "  goto tp_access", "  jump r3_transit\n  jump tp_transit\n  goto tp_access"
    )
    .replace("  udp dport 9002 drop", VETO)
)


def tunnel_routes(routes):
    routes["mappings"] = [
        m | {"index": socket.if_nametoindex(m["interface"])}
        for m in json.loads(Path("/work/relays.json").read_bytes())
    ]


def attach_translator(manifest, uid):
    """Use the same TUN flags and ownership checks as the installed translator."""
    from lanrith.runtime.translation import translation_runtime

    index = translation_runtime.create_link(manifest, uid)
    require(translation_runtime.existing(manifest, uid) == index, "translator link")
    ip("link", "set", manifest["interface"], "up")


def synthetic_manifest(mapping):
    """Use the same account, link and process lifecycle for both TAYGA suites."""
    name = mapping["interface"]
    address = mapping["ipv4"][:-1] + "1"
    text = (
        f"tun-device {name}\nipv4-addr {address}\nipv6-addr fd00:ff{name[-2:]}::1\n"
        f"prefix {mapping['prefix']}\nmap {mapping['ipv4']} {mapping['ipv6']}\nudp-cksum-mode calc\n"
    )
    return {
        "interface": name,
        "config": f"/run/{name}.conf",
        "text": text,
        "config_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "state_directory": f"/run/lanrith-{name}",
        "routes": [mapping["ipv4"] + "/32", mapping["prefix"]],
        "addresses": [],
    }


@contextmanager
def tayga(name, path, account):
    process = subprocess.Popen(
        [
            "/usr/lib/lanrith/tayga-internal",
            "-d",
            "--config",
            str(path),
            "--user",
            account,
            "--group",
            "nogroup",
        ]
    )
    try:
        time.sleep(0.12)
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
        result = k.publish(start + i, list(grants), tunnel_routes)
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


def tunnel():
    """Exercise the translator with synthetic routes in both directions."""
    require(os.getpid() == 1, "Requires disposable guest TUN devices")
    sys.path.insert(0, "/work/installed/usr/lib/lanrith")
    with topology() as peers, ExitStack() as stack:
        for index, mapping in enumerate(
            json.loads(Path("/work/relays.json").read_bytes())
        ):
            stack.enter_context(translator(synthetic_manifest(mapping), index))
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": k.site()},
            "/work/tunnel.nft",
            TUN_BASE,
        )
        k.initialize()
        for version in (4, 6):
            probe(peers, 0, version, 9000, False, 0.3, 35000 + version, target(version))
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
            k.publish(18, [tcp], tunnel_routes)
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
        for version in (4, 6):
            probe(peers, 0, version, 9000, False, 0.3, 34500 + version, target(version))
    print("T07 TAYGA NAT64 and NAT46 passed", flush=True)


ROOT = Path("/work/owner-tunnel")


def load(name):
    return json.loads((ROOT / name).read_bytes())


def prefix(net, version):
    return ipaddress.ip_network(
        next(
            item
            for item in net["prefixes"]
            if ipaddress.ip_network(item).version == version
        )
    )


def address(net, version):
    return str(prefix(net, version)[2])


def attachments(peers, networks, manifests):
    ip("link", "add", "wan", "type", "dummy")
    for index, (peer, network) in enumerate(zip(peers, networks, strict=True)):
        link = network["link"]
        require(link["parent"] == f"lan{index}", "physical VLAN parent")
        iface = link["interface"]
        tag = vlan(peer, index, link, mac(index))
        gateway_mac = Path("/sys/class/net", iface, "address").read_text().strip()
        for version in (4, 6):
            block = prefix(network, version)
            gateway = str(block[1])
            host = str(block[2])
            flags = ["nodad"] if version == 6 else []
            ip("address", "add", f"{gateway}/{block.prefixlen}", "dev", iface, *flags)
            ask(
                peer,
                "ip",
                "address",
                "add",
                f"{host}/{block.prefixlen}",
                "dev",
                tag,
                *flags,
            )
            ip(
                "neigh",
                "replace",
                host,
                "lladdr",
                mac(index),
                "nud",
                "permanent",
                "dev",
                iface,
            )
            ask(
                peer,
                "ip",
                "neigh",
                "replace",
                gateway,
                "lladdr",
                gateway_mac,
                "nud",
                "permanent",
                "dev",
                tag,
            )
            remote = [str(prefix(networks[1 - index], version))]
            for component in manifests:
                remote.extend(
                    row
                    for row in component["routes"]
                    if ipaddress.ip_network(row).version == version
                )
            for route in remote:
                ask(peer, "ip", "route", "replace", route, "via", gateway, "dev", tag)
            ask(peer, "listen", version, host)


@contextmanager
def translator(item, index):
    name = item["interface"]
    account = "lanrith-" + name
    try:
        uid = pwd.getpwnam(account).pw_uid
    except KeyError:
        uid = 881 + index
        with Path("/etc/passwd").open("a") as output:
            output.write(f"{account}:x:{uid}:65534::/nonexistent:/usr/sbin/nologin\n")
    path = Path(item["config"])
    path.write_text(item["text"])
    require(
        hashlib.sha256(path.read_bytes()).hexdigest() == item["config_sha256"],
        "config digest",
    )
    state = Path(item["state_directory"])
    state.mkdir(parents=True, exist_ok=True)
    os.chown(state, uid, 65534)
    attach_translator(item, uid)
    for route in item["routes"]:
        ip("route", "add", route, "dev", name)
    for local in item["addresses"]:
        ip("address", "add", local, "dev", name, *(["nodad"] if ":" in local else []))
    with tayga(name, path, account):
        yield


def projection(data, routes):
    from lanrith.runtime.policy import paths

    links = paths.interfaces()
    names = set(paths.verified(data["topology"], links))
    require(names == {"devices", "home"}, ("attachment", names))
    live = paths.projection(data, links, paths.routes(), names, routes["sampled"])
    routes.clear()
    routes.update(live)


def owner_grant(networks, source, family, direction, service):
    network = networks[source]
    item = k.grant(
        source,
        family,
        direction,
        service,
        {"network": networks[1 - source]["link"]["network"]},
    )
    item["endpoint"] = {
        "address": address(network, family),
        "location": {
            "network": {
                "link": network["link"],
                "prefix": str(prefix(network, family)),
                "mac": mac(source),
            }
        },
    }
    return item


def owner_exercise(peers, data, version, start, alias):
    networks = data["topology"]["networks"]
    local = address(networks[0], version)
    sequence = start
    first = 26000 + 10 * start

    def publish(*entries, missing=False):
        nonlocal sequence

        def project(routes):
            projection(data, routes)
            actual = {row["interface"] for row in routes["mappings"]}
            expected = {"nat64-internal", "nat46"}
            if missing:
                expected.remove("nat46" if version == 4 else "nat64-internal")
            require(actual == expected, ("owner path verification", expected, actual))

        result = k.publish(sequence, list(entries), project)
        # The two opportunistic NAT64 pools must stay unsupported.
        require(result["unsupported"] >= 2, ("pool status", result))
        sequence += 1

    def packet(port, allowed, index):
        probe(
            peers, 0, version, port, allowed, 0.26, first + index, alias, address=local
        )

    udp = {"udp": [{"from": 9000, "to": 9003}]}
    sender = owner_grant(networks, 0, version, "from_device", udp)
    recipient = owner_grant(networks, 1, 10 - version, "to_device", udp)
    packet(9000, False, 1)
    publish(sender)
    packet(9000, True, 2)
    packet(9002, False, 3)
    publish(sender, recipient)
    packet(9000, True, 2)
    publish(recipient)
    packet(9000, True, 2)
    packet(9002, False, 4)
    publish()
    packet(9000, False, 2)
    tcp = owner_grant(
        networks, 0, version, "from_device", {"tcp": [{"from": 443, "to": 443}]}
    )
    publish(tcp)
    packet(443, True, 5)
    packet(444, False, 6)
    publish()
    packet(443, False, 5)
    publish(sender)
    packet(9000, True, 7)
    # Change the attested file only in this disposable guest. The running
    # translator keeps serving the independent control on the original map.
    config = next(
        item["config"]
        for item in data["translators"]
        if item["interface"] == ("nat46" if version == 4 else "nat64-internal")
    )
    path = Path(config)
    original = path.read_bytes()
    try:
        path.write_bytes(original + b"# changed\n")
        publish(sender, missing=True)
        packet(9000, False, 7)
    finally:
        path.write_bytes(original)
    publish(sender)
    packet(9000, True, 8)
    publish()
    packet(9000, False, 8)


def owner_tunnel():
    """Validate addresses and translated traffic with the generated owner configuration."""
    require(os.getpid() == 1, "Disposable guest only")
    sys.path.insert(0, "/work/installed/usr/lib/lanrith")
    config = load("config.json")
    data = load("evidence.json")
    manifests = load("translators.json")
    controls = [row for item in data["translators"] for row in item["mappings"]]
    aliases = {row["kind"]: row for row in controls}
    networks = data["topology"]["networks"]
    v6 = str(
        ipaddress.IPv6Network(aliases["nat64"]["prefix"])[
            int(ipaddress.IPv4Address(address(networks[1], 4)))
        ]
    )
    v4 = aliases["nat46"]["ipv4"]
    # The suite uses the exact offline shadow projection as the owner
    # rulebook. Its activation and migration identifiers are private test data.
    config["mode"] = "enforce"
    k.OWNER = data["owner_revision"]
    config["installation"]["migration"] = k.site()["migration"]
    with topology() as peers, ExitStack() as stack:
        attachments(peers, networks, manifests)
        for index, item in enumerate(manifests):
            stack.enter_context(translator(item, index))
        k.provision(
            config,
            ROOT / "extension.nft",
            (ROOT / "owner.nft").read_text(),
            data["interfaces"],
        )
        k.initialize()
        with k.daemon("helper", "serve", k.SOCK):
            owner_exercise(peers, data, 6, 1, v6)
            owner_exercise(peers, data, 4, 20, v4)
        run(k.PREFIX + "recover", "verify")
    print("T07 owner VLANs, live map verification and TAYGA passed", flush=True)
