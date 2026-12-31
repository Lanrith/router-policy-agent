"""Exercise scoped proxy and accounting, real leases and routed services together.

The guest emulates the NAS on tagged veth links. The agent has no control
over admission, DHCP, the ordinary listener addresses or VLAN selection.
"""

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from qualification import kernel as k
from qualification import radius as r
from qualification import service
from qualification.network import ask, ip, probe, require, run, topology

MAC = "02:ab:cd:ef:00:01"
CAMERA = "02:ab:cd:ef:00:08"
HOME = "192.168.10.100"
LAN = "peer0.22"
SCOPE = Path("/usr/share/lanrith/policy-evidence-v1.json")
LEASES = Path("/run/router-policy-leases/current")
RULE = {**service.RULE, "peer": {"network": "home"}, "ports": [9000, 9002]}


def connect(peers):
    config = json.loads((Path("/work/site") / SCOPE.relative_to("/")).read_bytes())
    for i, net in enumerate(config["topology"]["networks"]):
        link = net["link"]
        require(link["network"] == ["devices", "home"][i], "fixture changed")
        link["parent"] = f"lan{i}"
        vid = str(link["vlan"])
        tagged = f"peer{i}.{vid}"
        addr = "192.168." + ("22" if not i else "10")
        ip(
            "link",
            "add",
            "link",
            link["parent"],
            "name",
            link["interface"],
            "type",
            "vlan",
            "id",
            vid,
        )
        ip("link", "set", link["interface"], "up")
        ip("addr", "add", addr + ".1/24", "dev", link["interface"])
        peer = peers[i]
        ask(
            peer,
            "ip",
            "link",
            "add",
            "link",
            f"peer{i}",
            "name",
            tagged,
            "type",
            "vlan",
            "id",
            vid,
        )
        ask(peer, "ip", "link", "set", tagged, "address", CAMERA if i else MAC, "up")
    for address in ("10.255.254.10", "10.255.254.40"):
        ip("addr", "add", address + "/32", "dev", "lo")
    # This isolated NAS has a separate veth trunk per peer. Give the
    # admission module the same parent names as the owner facts sampler.
    radius_path = Path("/usr/share/lanrith/radius.json")
    manifest = json.loads(radius_path.read_bytes())
    for scope in manifest["scopes"].values():
        for network in config["topology"]["networks"]:
            link = network["link"]
            selected = scope["links"].get(link["network"])
            if selected:
                require(selected["interface"] == link["interface"], "radius link")
                selected["parent"] = link["parent"]
    k.save(radius_path, manifest)
    k.save(SCOPE, config)
    return config


@contextmanager
def daemon(*args):
    logfile = Path("/run") / (Path(args[0]).name + ".test-log")
    with logfile.open("w") as stream:
        child = subprocess.Popen(
            args,
            stdout=stream,
            stderr=subprocess.STDOUT,
            env={**os.environ, "KEA_LOCKFILE_DIR": "/run/lock/kea"},
        )
        try:
            time.sleep(0.12)
            require(child.poll() is None, ("failed startup", args[0]))
            yield
            require(child.poll() is None, ("unexpected exit", args[0]))
        except Exception:
            print(logfile.name, logfile.read_text()[-900:], flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=6)


@contextmanager
def ordinary():
    for name in ("/run/kea", "/run/lock/kea", "/var/lib/kea", LEASES.parent):
        folder = Path(name)
        folder.mkdir(exist_ok=True, parents=True)
        folder.chmod(0o750)
        shutil.chown(folder, "_kea", "_kea")
    Path("/run/unbound.conf").write_text(
        'server:\n    interface: 10.255.254.10\n    chroot: ""\n    directory: "/run"\n'
        '    pidfile: ""\n    use-syslog: no\n    access-control: 192.168.22.0/24 allow\n    access-control: 192.168.10.0/24 allow\n'
        '    local-zone: "test." static\n    local-data: "router.test. IN A 192.168.22.1"\n'
    )
    Path("/run/chrony.conf").write_text(
        "bindaddress 10.255.254.40\nallow 192.168.22.0/24\nallow 192.168.10.0/24\nlocal stratum 10\n"
        "pidfile /run/chronyd.pid\ncmdport 0\nbindcmdaddress /\n"
    )
    kea = ("setpriv", "--reuid=_kea", "--regid=_kea", "--init-groups")
    caps = "-all,+net_bind_service,+net_raw"
    with (
        daemon(
            *kea,
            "--inh-caps=" + caps,
            "--ambient-caps=" + caps,
            "/usr/sbin/kea-dhcp4",
            "-c",
            "/work/installed/etc/kea/kea-dhcp4.conf",
        ),
        daemon("/usr/sbin/unbound", "-d", "-c", "/run/unbound.conf"),
        daemon("/usr/sbin/chronyd", "-x", "-n", "-4", "-f", "/run/chrony.conf"),
        daemon(*kea, "/usr/lib/lanrith/policy-facts", "leases"),
    ):
        yield


def acquire(peer, camera=False):
    link = "peer1.1" if camera else LAN
    network, other = (
        ("192.168.10.", "192.168.22.") if camera else ("192.168.22.", "192.168.10.")
    )
    lease = ask(peer, "dhcp", link, None)
    require(
        lease[0].startswith(network)
        and lease[1:] == ["10.255.254.10", "10.255.254.40"],
        "Kea assignment",
    )
    ask(peer, "ip", "addr", "add", lease[0] + "/24", "dev", link)
    for subnet in ("10.255.254.0/24", other + "0/24"):
        ask(peer, "ip", "route", "add", subnet, "via", network + "1", "dev", link)
    ask(peer, "listen", 4, lease[0])
    return lease


def check(peers, lease, allowed, label, camera=False):
    require(ask(peers[0], "dhcp", LAN, lease[0]) == lease, "DHCP renewal")
    require(ask(peers[0], "services", lease), "ordinary services")
    for port, expected in [(9000, allowed), (9002, False)]:
        probe(
            peers,
            0,
            4,
            port,
            expected,
            source=30000 + port,
            address=lease[0],
            target=HOME,
        )
    probe(peers, 1, 4, 9000, allowed, source=38000, address=HOME, target=lease[0])
    probe(peers, 0, 4, 9003, camera, source=39003, address=lease[0], target=HOME)
    print("T12 DHCP, DNS, NTP, static allow and veto,", label, flush=True)


@contextmanager
def sample(config):
    sys.path.insert(0, "/usr/lib/lanrith")
    from lanrith.runtime.policy import facts

    stop = threading.Event()

    def publish():
        data, routes = facts.collect(config)
        k.save(k.DATA / "facts.json", data, k.GROUP)
        k.refresh(lambda projection: projection.update(routes))

    def refresh():
        while not stop.wait(0.18):
            publish()

    publish()
    worker = threading.Thread(target=refresh, daemon=True)
    worker.start()
    try:
        yield
        require(worker.is_alive(), "sample worker")
    finally:
        stop.set()
        worker.join(2)


class Session:
    def __init__(self, policy, port, source, ssid="", n=1):
        self.n = n
        self.policy, self.port, self.ssid = policy, port, ssid
        self.source = source
        result = r.login(
            policy,
            n,
            port,
            "Accept",
            22 if port == 5 or ssid == "Guest" else None,
            ssid,
        )
        self.token = re.search(r"Class = (.+)", result).group(1).strip()
        receipt = r.journal()[-1]
        self.receipt = receipt["cursor"]
        self.received_ms = receipt["received_ms"]
        require(receipt["event"]["admission"]["source"] == source, "admission source")
        self.start = int(time.time())

    def account(self, lease, kind="Start", vlan=22, lost=False):
        stamp = int(time.time())
        if kind == "Start":
            self.start = stamp
        if kind == "Interim-Update" and stamp <= self.start:
            time.sleep(1.02)
            stamp = int(time.time())
        inputs = (
            f'Class = {self.token}\nNAS-Port = {self.port}\nCalling-Station-Id = "02-AB-CD-EF-00-{self.n:02d}"\n'
            f'Acct-Status-Type = {kind}\nAcct-Session-Id = "lease-{self.receipt}"\n'
            f"Acct-Session-Time = {stamp - self.start}\nEvent-Timestamp = {stamp}\nAcct-Delay-Time = 0\n"
            f"Framed-IP-Address = {lease[0]}\n"
        )
        if vlan is not None:
            inputs += f'Tunnel-Private-Group-Id = "{vlan}"\n'
        if self.ssid:
            inputs += f'Called-Station-Id = "02-00-00-00-00-01:{self.ssid}"\n'
        response = r.send(self.policy, inputs, kind="acct", wifi=bool(self.ssid))
        require(response.startswith("Accounting-Response"), "NAS response")
        if lost:
            require(not (r.JOURNAL / "ready").stat().st_size, "lost event hidden")
            return
        key = {"Start": "start", "Interim-Update": "interim", "Stop": "stop"}[kind]
        require(key in r.journal()[-1]["event"], "missing receipt")


def wait(count, login=None, reason=None, timeout=6):
    end = time.monotonic() + timeout
    rows = []
    while time.monotonic() < end:
        health = service.health()
        if (
            health.get("reason") == "verified"
            and health["report"]["contributions"] == count
        ):
            if login is None:
                return
            rows = json.loads(run(k.PREFIX + "status", "admissions"))["entries"]
            if any(
                row["receipt"] == login.receipt
                and row["source"] == login.source
                and row["reason"] == reason
                for row in rows
            ):
                return
        time.sleep(0.09)
    print(
        "latest observations",
        (k.DATA / "facts.json").read_text()[:1024],
        rows[-2:],
        flush=True,
    )
    raise AssertionError(("installation", count, reason, health))


def member(enabled=True, camera=False):
    devices = []
    groups = []
    for identity, key, rules in (
        (
            "device-1",
            MAC,
            [RULE, {**RULE, "id": "reply", "direction": "to_device"}]
            if enabled
            else [],
        ),
        (
            "camera",
            CAMERA,
            [
                {
                    **RULE,
                    "direction": "to_device",
                    "peer": {"network": "devices"},
                    "ports": [9003],
                }
            ]
            if camera
            else [],
        ),
    ):
        devices.append({"id": identity, "key": key, "mac": key, "active": True})
        if rules:
            body = service.encode({"schema_version": 3, "rules": rules}).decode()
            groups.append(
                {
                    "id": "group-" + identity,
                    "members": [identity],
                    "document": {"policy": body},
                }
            )
    devices.sort(key=lambda row: row["id"])
    groups.sort(key=lambda row: row["id"])
    service.submit({"devices": devices, "groups": groups})


def exercise(policy, peers, lease, home):
    member(False)
    wait(0)
    # Never interpret an Access-Accept as evidence of delivered placement.
    time.sleep(1.03)
    with r.daemon(r.UPSTREAM):
        login = Session(policy, 5, "upstream")
        wait(0, login, "awaiting_accounting")
        login.account(lease)
        wait(0, login, "no_current_rule")
        check(peers, lease, False, "no policy group")
        member()
        wait(2, login, "eligible")
        check(peers, lease, True, "dynamic placement")
    cached = Session(policy, 5, "outage_cache")
    replaced(cached, 0)
    cached.account(lease)
    wait(0, cached, "admission_only")
    check(peers, lease, False, "cached replacement")
    cached.account(lease, "Interim-Update")
    wait(0, cached, "admission_only")
    cached.account(lease, "Stop")
    wait(0, cached, "retired")

    with r.daemon(r.UPSTREAM):
        # The fixed SSID has no expected VLAN. Ignore the stripped assignment.
        camera = Session(policy, 8, "upstream", "Camera", 8)
        camera.account(home, vlan=1)
        member(camera=True)
        wait(1, camera, "eligible")
        require(ask(peers[1], "dhcp", "peer1.1", home[0]) == home, "camera lease")
        require(ask(peers[1], "services", home), "camera services")
        upstream = Session(policy, 6, "upstream")
        upstream.account(lease, vlan=None)
        wait(1, upstream, "placement_unverified")
        check(peers, lease, False, "missing VLAN", True)
        upstream.account(lease, "Interim-Update")
        wait(3, upstream, "eligible")
        check(peers, lease, True, "fixed placement", True)
    fixed = Session(policy, 6, "outage_cache")
    replaced(fixed, 1)
    fixed.account(lease)
    check(peers, lease, False, "fixed cache", True)
    with r.daemon(r.UPSTREAM):
        restored = Session(policy, 6, "upstream")
        wait(1, restored, "awaiting_accounting")
        restored.account(lease)
        wait(3, restored, "eligible")
        check(peers, lease, True, "upstream readmission", True)
    settings = r.UPSTREAM / "sites-enabled/default"
    original = settings.read_text()
    settings.write_text(original.replace("02ABCDEF0002", "02ABCDEF0001"))
    with r.daemon(r.UPSTREAM):
        local = Session(policy, 6, "local_default")
        replaced(local, 1)
        local.account(lease)
        member(False, True)
        wait(1, local, "admission_only")
        local.account(lease, "Interim-Update")
        member(camera=True)
        wait(1, local, "admission_only")
        check(peers, lease, False, "local replacement, directory re-enrollment", True)
        local.account(lease, "Stop")
        wait(1, local, "retired")
        wifi = Session(policy, 7, "local_default", "Guest")
        wifi.account(lease)
        wait(1, wifi, "admission_only")
        check(peers, lease, False, "Guest local admission", True)
        wifi.account(lease, "Stop")
        wait(1, wifi, "retired")
    settings.write_text(original)
    with r.daemon(r.UPSTREAM):
        mismatch = Session(policy, 5, "upstream")
        mismatch.account(lease, vlan=1)
        wait(1, mismatch, "placement_unverified")
        check(peers, lease, False, "accounting mismatch", True)
        active = Session(policy, 5, "upstream")
        active.account(lease)
        wait(3, active, "eligible")
        check(peers, lease, True, "correlated recovery", True)
        with (r.JOURNAL / "progress").open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = r.journal()
            active.account(lease, "Stop", lost=True)
            cutoff = time.monotonic() + 2
            r.login(policy, 1, 5, "Accept", 22)
            require(r.journal() == previous, "unexpected commit under contention")
        time.sleep(max(0, cutoff - time.monotonic()))
        check(peers, lease, False, "lost receipt")
        # A later successful append must not heal the lost Stop.
        camera.account(home, "Interim-Update")
        require(not (r.JOURNAL / "ready").stat().st_size, "broken epoch healed")
        check(peers, lease, False, "later interim on broken epoch")
        run(r.MODULE, "bootstrap")
        member(camera=True)
        wait(0)
        check(peers, lease, False, "new epoch without new logins")
        recovered = Session(policy, 5, "upstream")
        recovered.account(lease)
        wait(2, recovered, "eligible")
        check(peers, lease, True, "new epoch with fresh evidence")
        recovered.account(lease, "Stop")
        wait(0, recovered, "retired")


def replaced(login, remaining):
    wait(remaining, login, "admission_only", 2)
    elapsed = k.now()["utc_ms"] - login.received_ms
    require(0 <= elapsed <= 2000, ("replacement over W", elapsed))
    print("T12", login.source, "verified withdrawal ms", elapsed, flush=True)


def main():
    policy = r.prepare()
    shutil.copytree(
        "/work/installed/usr/lib/lanrith", "/usr/lib/lanrith", dirs_exist_ok=True
    )
    sys.path.insert(0, "/usr/lib/lanrith")
    with topology() as peers, r.reply_observer():
        config = connect(peers)
        site = k.site()
        site["topology"] = config["topology"]
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": site},
            "/work/access.nft",
            k.BASE,
            ["lan.1", "lan.22"],
        )
        run(r.MODULE, "bootstrap")
        r.proof("port-a")
        with ordinary(), r.daemon(r.PROXY):
            with r.daemon(r.UPSTREAM):
                r.login(policy, 1, 5, "Accept", 22)
                home = acquire(peers[1], True)
                require(home[0] == HOME, "unexpected allocation")
                lease = acquire(peers[0])
                check(peers, lease, False, "agent stopped")
            k.initialize()
            with (
                sample(config),
                k.daemon("helper", "serve", k.SOCK),
                k.daemon("reconcile", "reconcile", service.STATUS),
                k.daemon("collector", "serve"),
            ):
                exercise(policy, peers, lease, home)
