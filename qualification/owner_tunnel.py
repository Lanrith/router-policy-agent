"""Exercise the compiler's full VLAN, TUN, static and additive path together."""

import hashlib
import ipaddress
import json
import os
import pwd
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from qualification import kernel as k
from qualification.network import ask, ip, mac, probe, require, run, topology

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
        vlan = str(link["vlan"])
        tag = f"peer{index}.{vlan}"
        ip(
            "link",
            "add",
            "link",
            link["parent"],
            "name",
            iface,
            "type",
            "vlan",
            "id",
            vlan,
        )
        ip("link", "set", iface, "up")
        ask(
            peer,
            "ip",
            "link",
            "add",
            "link",
            f"peer{index}",
            "name",
            tag,
            "type",
            "vlan",
            "id",
            vlan,
        )
        ask(peer, "ip", "link", "set", tag, "address", mac(index), "up")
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
    ip("tuntap", "add", "dev", name, "mode", "tun", "user", account)
    ip("link", "set", name, "up")
    for route in item["routes"]:
        ip("route", "add", route, "dev", name)
    for local in item["addresses"]:
        ip("address", "add", local, "dev", name, *(["nodad"] if ":" in local else []))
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
        require(process.poll() is None, ("owner TAYGA failed", name))
        yield
    finally:
        process.terminate()
        process.wait(timeout=4)


def projection(data, routes):
    from lanrith.runtime.policy import paths

    links = paths.interfaces()
    names = set(paths.verified(data["topology"], links))
    require(names == {"devices", "home"}, ("attachment", names))
    live = paths.projection(data, links, paths.routes(), names, routes["sampled"])
    routes.clear()
    routes.update(live)


def grant(networks, source, family, direction, service):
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


def exercise(peers, data, version, start, alias):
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
    sender = grant(networks, 0, version, "from_device", udp)
    recipient = grant(networks, 1, 10 - version, "to_device", udp)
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
    tcp = grant(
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


def main():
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
        try:
            with k.daemon("helper", "serve", k.SOCK):
                exercise(peers, data, 6, 1, v6)
                exercise(peers, data, 4, 20, v4)
        except BaseException:
            for name in ("tp_access", "tp_boundary", "tp_transit"):
                print(run("nft", "list", "chain", "inet", "lanrith", name), flush=True)
            print(run("conntrack", "-L"), flush=True)
            raise
        run(k.PREFIX + "recover", "verify")
    print("T07 owner VLANs, live map verification and TAYGA passed", flush=True)
