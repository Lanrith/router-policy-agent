"""Exercise the real writer and owner extension on routed synthetic Ethernet."""

import grp
import json
import os
import pwd
import shutil
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from qualification.network import ask, endpoint, mac, probe, require, run, topology

PREFIX = "/usr/bin/router-policy-"
STORE = Path("/var/lib/router-policy-v3")
CONF = Path("/etc/router-policy-agent")
DATA = Path("/run/lanrith-policy")
SOCK = "/run/router-policy-helper/writer.sock"
VERIFIED = Path("/run/router-policy-reader/verified")
OWNER = "a" * 64
LINKS = ["lan0", "lan1"]
USERS = {"helper": 751, "collector": 752, "reconcile": 753, "reader": 980}
GROUP = 751
BASE = """table inet lanrith {
 chain r3_fallback { }
 chain tp_owner { ct mark set 0x4c520001 accept; }
 chain tp_access {
  udp dport 9001 goto tp_owner
  tcp dport 9010 goto tp_owner
  udp dport 9002 drop
  jump r3_fallback
  drop
 }
 chain forward {
  type filter hook forward priority 0; policy drop;
  ct state invalid,untracked drop
  ct state established,related ct direction reply ct mark 0x4c520001 accept
  goto tp_access
 }
}
"""


def now():
    return {
        "boot_ms": time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000,
        "utc_ms": time.time_ns() // 1000000,
    }


def save(path, item, gid=None, uid=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(item, separators=(",", ":")) + "\n")
    os.chown(tmp, uid, gid or 0)
    tmp.chmod(0o640 if gid is not None else 0o644)
    tmp.replace(path)


def link(index):
    return {
        "network": LINKS[index],
        "interface": LINKS[index],
        "parent": LINKS[index],
        "routing_domain": 0,
        "incarnation": 1,
        "vlan": 0,
    }


def prefix(index, version):
    return endpoint(index, version)[:-1] + ("0/24" if version == 4 else "/64")


def site():
    return {
        "owner_revision": OWNER,
        "issuer": "testing",
        "directory_authority": "b" * 64,
        "nas_interval_ms": 60000,
        "capacity": 1024,
        "migration": {
            "previous_image": "c" * 64,
            "preview_sha256": "d" * 64,
            "approved_owner_revision": OWNER,
        },
        "topology": {
            "schema": 1,
            "generation": 1,
            "networks": [
                {"link": link(i), "prefixes": [prefix(i, 4), prefix(i, 6)]}
                for i in range(2)
            ],
            "ports": [
                {"nas_id": "wired-switch", "attachment": "camera", "networks": ["lan0"]}
            ],
        },
    }


def refresh(project=None):
    sample = now()
    save(
        DATA / "clock.json",
        {
            "schema": 1,
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "synchronized": True,
            "uncertainty_ms": 10,
            "sampled": sample,
        },
    )
    routes = {
        "schema": 1,
        "topology_generation": 1,
        "generation": 1,
        "sampled": sample,
        "wan_online": False,
        "unsupported_paths": 0,
        "interfaces": {
            name: {"index": socket.if_nametoindex(name), "incarnation": 1}
            for name in LINKS
        },
        "routes": [
            dict(interface=name, prefix=prefix(i, v), **{"class": {"network": name}})
            for i, name in enumerate(LINKS)
            for v in (4, 6)
        ],
    }
    if project is not None:
        project(routes)
    save(DATA / "routes.json", routes, GROUP)
    return sample


def mark_verified(receipt):
    """Advance only the synthetic test reader's complete observation."""
    VERIFIED.parent.mkdir(exist_ok=True)
    os.chown(VERIFIED.parent, USERS["reader"], GROUP)
    VERIFIED.parent.chmod(0o750)
    tmp = VERIFIED.with_suffix(".tmp")
    tmp.write_text("LRD1" + receipt * 2)
    os.chown(tmp, USERS["reader"], GROUP)
    tmp.chmod(0o640)
    tmp.replace(VERIFIED)


def prepare_accounts():
    for role, uid in USERS.items():
        name = "router-policy-" + role
        try:
            require(pwd.getpwnam(name).pw_uid == uid, ("test account", role))
        except KeyError:
            with Path("/etc/passwd").open("a") as out:
                out.write(f"{name}:x:{uid}:{GROUP}::/nonexistent:/usr/sbin/nologin\n")
    for path in (
        STORE / "writer",
        STORE / "history",
        Path("/run/router-policy-helper"),
        Path("/run/router-policy-reconcile"),
        Path("/run/router-policy-collector"),
    ):
        path.mkdir(parents=True, exist_ok=True)
        helper = path.name.endswith(("helper", "writer"))
        role = (
            "collector"
            if path.name.endswith("collector")
            else "helper"
            if helper
            else "reconcile"
        )
        os.chown(path, USERS[role], GROUP)
        path.chmod(0o750 if str(path).startswith("/run") else 0o700)


def args(role, *commands):
    caps = "-all,+net_admin" if role == "helper" else "-all"
    return [
        "setpriv",
        "--reuid=" + str(USERS[role]),
        "--regid=" + str(GROUP),
        "--groups="
        + ",".join(
            str(grp.getgrnam(name).gr_gid)
            for name in (
                ["lanrith-evidence", "lanrith-records"]
                if role == "collector"
                else ["lanrith-evidence"]
            )
        )
        if role in ("helper", "collector")
        else "--clear-groups",
        "--inh-caps=" + caps,
        "--ambient-caps=" + caps,
        "--bounding-set=" + caps,
        PREFIX + ("collector" if role == "reconcile" else role),
        *commands,
    ]


def provision(config, extension="/work/extension.nft", base=BASE, interfaces=LINKS):
    prepare_accounts()
    mark_verified("d" * 64)
    sys.path.insert(0, "/work/usr/lib/lanrith")
    from lanrith.runtime.radius import journal

    for group, gid in (("lanrith-evidence", 747), ("lanrith-records", 748)):
        if group + ":" not in Path("/etc/group").read_text():
            with Path("/etc/group").open("a") as groups:
                groups.write(f"{group}:x:{gid}:\n")
    journal.bootstrap({"clients": [{"name": "wired-switch"}]})
    save(CONF / "agent-v1.json", config)
    rules = Path("/etc/nftables.conf")
    rules.write_text(base)
    path = Path("/usr/share/lanrith/policy-v3.nft")
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(extension, path)
    run("nft", "-f", str(rules))
    run("nft", "-f", str(path))
    fingerprint = json.loads(run(PREFIX + "profile", "inspect"))["kernel_sha256"]
    inputs = [
        "--config",
        str(CONF / "agent-v1.json"),
        "--ruleset",
        str(rules),
        "--extension",
        str(path),
    ]
    contract = json.loads(
        run(
            PREFIX + "profile",
            "compile",
            *inputs,
            "--kernel-sha256",
            fingerprint,
            *(arg for name in interfaces for arg in ("--interface", name)),
        )
    )
    save(CONF / "profile-v1.json", contract)
    require(
        json.loads(
            run(
                PREFIX + "profile",
                "verify",
                *inputs,
                "--profile",
                str(CONF / "profile-v1.json"),
            )
        )
        == contract,
        "profile disagreement",
    )
    refresh()


def initialize():
    run(*args("helper", "initialize"))
    run(*args("reconcile", "initialize", "--epoch", "1"))
    run(PREFIX + "recover", "arm", "--owner-revision", OWNER)


@contextmanager
def daemon(role, action, ready=None):
    def stamp():
        if not ready or not Path(ready).is_socket():
            return None
        info = Path(ready).stat()
        return info.st_ino, info.st_ctime_ns

    previous = stamp()
    process = subprocess.Popen(args(role, action))
    try:
        if ready:
            end = time.monotonic() + 8
            while stamp() in (None, previous):
                require(
                    process.poll() is None and time.monotonic() < end,
                    ("failed start", role),
                )
                time.sleep(0.02)
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)


def exact(stream, size):
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        require(part, "incomplete IPC frame")
        data += part
    return data


def request(path, message, uid):
    data = json.dumps(message, separators=(",", ":")).encode()
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        try:
            os.setegid(GROUP)
            os.seteuid(uid)
            stream.connect(str(path))
        finally:
            os.seteuid(0)
            os.setegid(0)
        stream.sendall(struct.pack("!4sI", b"LRP1", len(data)) + data)
        stream.shutdown(socket.SHUT_WR)
        magic, size = struct.unpack("!4sI", exact(stream, 8))
        require(magic == b"LRP1" and 0 < size <= 2**21, "response framing")
        return json.loads(exact(stream, size))


def grant(
    index=0, version=4, direction="from_device", service=None, peer=None, episode="e"
):
    sample = now()
    return {
        "endpoint": {
            "address": endpoint(index, version),
            "location": {
                "network": {
                    "link": link(index),
                    "prefix": prefix(index, version),
                    "mac": mac(index),
                }
            },
        },
        "direction": direction,
        "episode": episode * 64,
        "peer": peer or {"network": LINKS[1 - index]},
        "service": service or {"udp": [{"from": 9000, "to": 9004}]},
        "expires_ms": sample["utc_ms"] + 60000,
        "expires_boot_ms": sample["boot_ms"] + 60000,
    }


def proposal(generation, grants, project=None):
    sample = refresh(project)
    update = {
        "schema": 1,
        "owner_revision": OWNER,
        "revision": {
            "writer_epoch": 1,
            "generation": generation,
            "topology_generation": 1,
        },
        "anchor": sample,
        "directory_receipt": VERIFIED.read_text()[4:68],
        "position": {
            "epoch": json.loads(Path("/run/lanrith-radius/origin.json").read_bytes())[
                "epoch"
            ],
            "cursor": int(Path("/run/lanrith-radius/progress").read_text().split()[0]),
        },
        "grants": grants,
    }
    return update


def publish(generation, grants, project=None):
    update = proposal(generation, grants, project)
    sample = update["anchor"]
    result = request(SOCK, {"publish": update}, USERS["reconcile"])
    require(
        result.get("outcome") == "verified"
        and result["revision"] == update["revision"],
        ("unverified publication", generation, result, sample, now()),
    )
    return result


def main():
    with topology() as peers:
        provision({"schema": 1, "mode": "enforce", "installation": site()})
        initialize()
        probe(peers, 0, 4, 9000, False)
        with daemon("helper", "serve", SOCK):
            publish(1, [grant()])
            probe(peers, 0, 4, 9000, True)
            probe(peers, 0, 4, 9002, False)
            probe(peers, 1, 4, 9000, False)
            remaining = grant(1, 4, "to_device", {"udp": [{"from": 9000, "to": 9000}]})
            broad = grant()
            publish(2, [remaining, broad])
            probe(peers, 0, 4, 9000, True)
            probe(peers, 0, 4, 9003, True)
            publish(3, [remaining])
            probe(peers, 0, 4, 9000, True)
            probe(peers, 0, 4, 9003, False)
            publish(4, [])
            probe(peers, 0, 4, 9000, False)
            publish(5, [remaining])
            # UDP can establish a fresh exchange on the same tuple only in
            # an independently permitted initiation direction.
            probe(peers, 0, 4, 9000, True)
            probe(peers, 0, 4, 9000, True, source=41000)
            publish(6, [grant(0, 6)])
            probe(peers, 0, 6, 9000, True)
            probe(peers, 1, 6, 9000, False)
            probe(peers, 0, 6, 9002, False)
            tcp = {"tcp": [{"from": 9011, "to": 9011}]}
            publish(7, [grant(1, 6, "to_device", tcp)])
            probe(peers, 0, 6, 9011, True, 0.5)
            probe(peers, 0, 6, 9010, True, 0.5)
            publish(8, [])
            probe(peers, 0, 6, 9011, False)
            probe(peers, 0, 6, 9010, True, 0.5)
            for i, version in enumerate([4, 6]):
                service = {"icmp": [8]} if version == 4 else {"icmpv6": [128]}
                publish(9 + i, [grant(0, version, service=service)])
                require(
                    ask(peers[0], "ping", version, endpoint(1, version)),
                    ("echo", version),
                )
            publish(11, [])
            probe(peers, 0, 6, 9000, False)

            from qualification import continuity, expiry

            continuity.changes(peers, 64, first=12)
            expiry.exercise(peers, first=77, withdrawal_ms=2_000)
    print("kernel checks passed", flush=True)
