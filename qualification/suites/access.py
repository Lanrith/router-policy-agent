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
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Event

from . import directory, service
from . import kernel as k
from . import radius as r
from .network import ask, ip, measurement, probe, require, run, topology, vlan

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
        addr = "192.168." + ("22" if not i else "10")
        vlan(peers[i], i, link, CAMERA if i else MAC)
        ip("addr", "add", addr + ".1/24", "dev", link["interface"])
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
def observed_topology():
    """Finish assigning the guest VLAN parents before the observer loads its manifest."""
    with topology() as peers:
        data = connect(peers)
        with r.reply_observer():
            yield peers, data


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
            print(
                json.dumps({"service_failures": r.failure_counts(logfile)}), flush=True
            )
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
    print(json.dumps({"observations": len(rows)}), flush=True)
    raise AssertionError("installation not observed")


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


def install_runtime():
    shutil.copytree(
        "/work/installed/usr/lib/lanrith", "/usr/lib/lanrith", dirs_exist_ok=True
    )
    sys.path.insert(0, "/usr/lib/lanrith")


def provision(site, config):
    site["topology"] = config["topology"]
    k.provision(
        {"schema": 1, "mode": "enforce", "installation": site},
        "/work/access.nft",
        k.BASE,
        ["lan.1", "lan.22"],
    )


def main():
    policy = r.prepare()
    install_runtime()
    with observed_topology() as (peers, config):
        site = k.site()
        provision(site, config)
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


# This table is a direct transcription of the placement cases. None of
# these expectations are inferred from the generated unlang or its manifest.
# The seven columns are dynamic, dynamic with NAS default, dynamic with local
# network, fixed expected (reject, local), fixed unbound (reject, local).
# A zero means accept without an override. R means refuse.
R = -1
ALL_R = (R,) * 7
REJECTS = (R, 0, 22, R, 0, R, 0)
CASES = {
    8: ("accept", 22, (22, 22, 22, 0, 0, 0, 0)),
    4: ("accept", None, (R, 0, R, 0, 0, 0, 0)),
    5: ("accept", 1, (1, 1, 1, R, R, 0, 0)),
    6: ("accept", 98, (R, R, R, R, R, 0, 0)),
    2: ("reject", None, REJECTS),
    14: ("reject", None, REJECTS),
    15: ("reject", None, REJECTS),
    3: ("challenge", None, ALL_R),
    7: ("invalid", None, ALL_R),
    10: ("invalid", None, ALL_R),
    11: ("invalid", None, ALL_R),
    12: ("invalid", None, ALL_R),
}


def upstream_count():
    return r.UPSTREAM.with_suffix(".log").read_text().count("Received Access-Request")


def exchange(policy, medium, index, device):
    name = f"{medium}-{index}"
    wireless = medium == "wifi"
    upstream, supplied, outcomes = CASES[device]
    outcome = outcomes[index]
    sent = None if outcome <= 0 else outcome
    source = (
        None
        if outcome == R
        else ("upstream" if upstream == "accept" else "local_default")
    )
    cursor = len(r.journal())
    prior = upstream_count()
    response = r.login(
        policy,
        device,
        None if wireless else 20 + index,
        "Reject" if outcome == R else "Accept",
        sent,
        name if wireless else "",
    )
    require(upstream_count() == prior + 1, ("upstream attempts", name, device))
    require(
        "Session-Timeout" not in response, ("unexpected session limit", name, device)
    )
    records = r.journal()
    require(len(records) == cursor + 1, ("logical receipts", name, device))
    record = records[-1]["event"]["admission"]
    expected = {
        "attachment": name,
        "placement": "fixed" if index >= 3 else "dynamic",
        "expected_network": "devices" if index in (3, 4) else None,
        "reject_action": "accept_local" if index in (1, 2, 4, 6) else "reject",
        "upstream": upstream,
        "accepted": outcome != R,
        "source": source,
        "supplied_vlan": supplied,
        "sent_vlan": sent,
    }
    actual = {field: record.get(field) for field in expected}
    require(expected == actual, ("admission evidence", name, device, actual, expected))
    return actual


def enrolled(path):
    # The same three actual directory identities exist for both powered-off
    # and enforcing runs. No test process impersonates a directory reader.
    body = service.encode({"schema_version": 3, "rules": [RULE]}).decode()
    changes = []
    for index, (number, active) in enumerate(
        [(1, True), (14, False), (15, True)], start=2
    ):
        changes += [
            f"""dn: uid=device{index},ou=users,{directory.DOMAIN}
changetype: modify
replace: telephoneNumber
telephoneNumber: 02:ab:cd:ef:00:{number:02d}
-
replace: description
description: {str(active).upper()}""",
            f"""dn: cn=g{index},ou=groups,{directory.DOMAIN}
changetype: modify
replace: description
description: {body}""",
        ]
    directory.ldap(path, "ldapmodify", "\n\n".join(changes) + "\n")


@contextmanager
def continuous(peers, lease, enforcing):
    stop = Event()

    def monitor():
        count = 0
        while not stop.is_set():
            probe(
                peers,
                0,
                4,
                9000,
                enforcing,
                source=42000,
                address=lease[0],
                target=HOME,
            )
            count += 1
            stop.wait(0.1)
        return count

    with ThreadPoolExecutor(max_workers=1) as executor:
        watching = executor.submit(monitor)
        try:
            yield
        finally:
            stop.set()
            observed = watching.result(timeout=3)
            require(observed > 0, "missing interleaved probes")
            print(
                json.dumps({"test": "T12", "continuous_probes": observed}), flush=True
            )


def verify_access(peers, lease, enforcing):
    require(lease[0].startswith("192.168.22."), "wrong control assignment")
    for port, expected in [(9000, enforcing), (9002, False)]:
        probe(
            peers,
            0,
            4,
            port,
            expected,
            source=33000 + port,
            address=lease[0],
            target=HOME,
        )


def compare_scopes(policy, peers, data, lease, enforcing):
    run(r.MODULE, "bootstrap")
    with ExitStack() as stack:
        stack.enter_context(r.daemon(r.PROXY))
        stack.enter_context(r.daemon(r.UPSTREAM))
        if enforcing:
            k.initialize()
            stack.enter_context(k.daemon("helper", "serve", k.SOCK))
            stack.enter_context(k.daemon("reconcile", "reconcile", service.STATUS))
            stack.enter_context(sample(data))
            stack.enter_context(k.daemon("collector", "serve"))
            stack.enter_context(k.daemon("reader", "serve"))
            wait(0)
            initial = service.health()["directory_started_ms"]
            time.sleep(1.04)
        control = Session(policy, 5, "upstream")
        control.account(lease)
        if enforcing:
            wait(1)
        verified = time.monotonic()
        results = []
        for medium in ("wired", "wifi"):
            for index in range(7):
                with continuous(peers, lease, enforcing):
                    for device in CASES:
                        if time.monotonic() - verified > 18:
                            control.account(lease, "Interim-Update")
                            if enforcing:
                                wait(1)
                            verified = time.monotonic()
                        results.append(exchange(policy, medium, index, device))
                verify_access(peers, lease, enforcing)
                measurement(
                    test="T12",
                    mode="enforce" if enforcing else "stopped",
                    scope=f"{medium}-{index}",
                    cases=len(CASES),
                    matched=True,
                )
        if enforcing:
            require(
                service.health()["directory_started_ms"] > initial,
                "no real directory renewal",
            )
        control.account(lease, "Stop")
        if enforcing:
            wait(0)
        verify_access(peers, lease, False)
        return results


def radius_matrix():
    """Compare the same requests while stopped and enforcing."""
    policy = r.prepare(Path("/work/matrix"))
    install_runtime()
    with directory.fixture() as (path, config), observed_topology() as (peers, data):
        data["topology"]["ports"] = [
            {
                "nas_id": scope["nas"],
                "attachment": name,
                "networks": sorted(scope["networks"]),
            }
            for name, scope in policy["scopes"].items()
        ]
        enrolled(path)
        site = k.site()
        directory.setup(site, path, config, interval=10_000)
        provision(site, data)
        directory.install(path, config)
        with ordinary():
            home = acquire(peers[1], True)
            lease = acquire(peers[0])
            require(home[0] == HOME, "control address")
            baseline = compare_scopes(policy, peers, data, lease, False)
            enforced = compare_scopes(policy, peers, data, lease, True)
            require(baseline == enforced, "firewall service affected NAS admission")
        print(
            "T12",
            len(baseline),
            "paired fixed and dynamic admission checks passed",
            flush=True,
        )
