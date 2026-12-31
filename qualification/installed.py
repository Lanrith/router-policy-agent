"""Start the generated units under the guest's own systemd system manager."""

import ctypes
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
import traceback
from pathlib import Path

from qualification import kernel as k
from qualification import service
from qualification.network import probe, require, run, topology

UNIT = "policy-test.service"
SYSTEM = Path("/etc/systemd/system")
COUNTER = "lanrith-radius-replies.socket"
MARKER = "lanrith.policy_test=disposable"


def disposable():
    require(MARKER in Path("/proc/cmdline").read_text().split(), "missing VM marker")
    require(Path("/suite").read_text() == "installed", "suite identity")
    require(os.listdir("/sys/class/net") == ["lo"], "external interface")


def copy(source, target, mode=0o644):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(mode)


def main():
    require(os.getpid() == 1, "initramfs only")
    disposable()
    for path in [
        "var/lib",
        "var/log",
        "var/cache",
        "etc/systemd/system",
        "var/tmp",
        "etc/tmpfiles.d",
        "root",
        "home",
        "opt",
        "media",
        "mnt",
        "srv",
        "dev/shm",
    ]:
        Path("/" + path).mkdir(parents=True, exist_ok=True)
    for folder in ("usr/lib/sysusers.d", "usr/lib/systemd/system"):
        for path in Path("/work", folder).glob("*"):
            copy(path, "/" + folder + "/" + path.name)
    for path in Path("/work/usr/lib/lanrith").rglob("*"):
        if path.is_file():
            copy(
                path,
                Path("/") / path.relative_to("/work"),
                0o755 if path.name == "radius-admission" else 0o644,
            )
    for path in Path("/work/installed").rglob("*"):
        if path.is_file():
            copy(
                path,
                Path("/") / path.relative_to("/work/installed"),
                0o755 if path.name == "policy-facts" else 0o644,
            )
    copy(
        "/work/site/usr/share/lanrith/policy-evidence-v1.json",
        "/usr/share/lanrith/policy-evidence-v1.json",
    )
    for secret in [
        "/var/lib/lanrith/credentials/directory_bind",
        "/usr/share/lanrith/trust/directory.pem",
    ]:
        path = Path(secret)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("qualification-placeholder\n")
        path.chmod(0o600)
    Path("/etc/machine-id").write_text("db3431ef126d4e91b423f2010ebeef77\n")
    run(
        "systemd-sysusers",
        "/usr/lib/sysusers.d/75-router-policy.conf",
        "/usr/lib/sysusers.d/lanrith-evidence.conf",
        "/usr/lib/sysusers.d/85-lanrith-additive.conf",
    )
    (SYSTEM / UNIT).write_text("""[Unit]
Description=Isolated policy installation qualification
DefaultDependencies=no
[Service]
Type=oneshot
TimeoutStartSec=180s
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
Environment=POLICY_ISOLATED_TEST=yes
WorkingDirectory=/
ExecStart=/usr/bin/python3 -u -m qualification.installed
""")
    os.execv(
        "/usr/lib/systemd/systemd",
        [
            "systemd",
            "--system",
            "--unit=" + UNIT,
            "--log-target=console",
            "--log-level=info",
            "--show-status=no",
        ],
    )


def ctl(*args):
    return run("systemctl", "--no-pager", *args).strip()


def active(*roles):
    for role in roles:
        name = "router-policy-" + role + ".service"
        require(ctl("is-active", name) == "active", name)
        require(
            ctl("show", "-p", "NRestarts", "--value", name) == "0",
            ("unexpected restart", name),
        )


def wait_path(path):
    for _ in range(75):
        if Path(path).exists():
            return
        time.sleep(0.08)
    raise AssertionError(("service startup", str(path)))


def check_leases():
    # Exercise the same Kea socket, hardening, paged read and UID as the
    # appliance. A separate, synthetic pair of networks hosts this test.
    config = json.loads(Path("/etc/kea/kea-dhcp4.conf").read_bytes())["Dhcp4"]
    for row in config["subnet4"]:
        device = row["interface"]
        address = row["subnet"].rsplit(".", 1)[0] + ".1/24"
        run(
            "ip",
            "link",
            "add",
            device,
            "type",
            "veth",
            "peer",
            "name",
            "dhcp" + str(row["id"]),
        )
        run("ip", "link", "set", "dhcp" + str(row["id"]), "up")
        run("ip", "link", "set", device, "up")
        run("ip", "addr", "add", address, "dev", device)
    path = Path("/run/router-policy-leases/current")
    require(not path.exists(), "missing Kea should not generate ownership")
    ctl("start", "kea-dhcp4-server.service")
    wait_path("/run/kea/kea4-ctrl-socket")
    wait_path(path)
    require(json.loads(path.read_bytes())["addresses"] == [], "empty Kea database")
    sys.path.insert(0, "/usr/lib/lanrith")
    from lanrith.runtime.dhcp import kea_observer

    lease = "192.168.22.109"

    def command(action, args):
        result = kea_observer.backend(
            {"command": action, "arguments": args}, time.monotonic() + 3, 16384
        )
        require(result["result"] == 0, ("Kea control command", result["result"]))

    command(
        "lease4-add",
        {
            "ip-address": lease,
            "subnet-id": 2,
            "hw-address": "02:00:00:00:00:39",
            "valid-lft": 3600,
        },
    )
    for _ in range(40):
        rows = json.loads(path.read_bytes())["addresses"]
        if rows:
            break
        time.sleep(0.1)
    require(
        len(rows) == 1
        and rows[0]["network"] == "devices"
        and rows[0]["address"] == lease,
        "exact Kea observation",
    )
    command("lease4-del", {"ip-address": lease})
    for _ in range(40):
        if not json.loads(path.read_bytes())["addresses"]:
            break
        time.sleep(0.1)
    require(json.loads(path.read_bytes())["addresses"] == [], "stale Kea observation")
    ctl("stop", "kea-dhcp4-server.service")
    for _ in range(30):
        if not path.exists():
            break
        time.sleep(0.1)
    require(not path.exists(), "orphaned ownership file")
    active("leases")
    print("T04 installed Kea ownership, deletion and observer outage", flush=True)


def boot(peers):
    # Load the full installed package before the minimal component
    # fixtures add their own RADIUS-only import path.
    sys.path.insert(0, "/usr/lib/lanrith")
    import lanrith

    require(
        Path(lanrith.__file__).is_relative_to("/usr/lib/lanrith"), "package mismatch"
    )
    k.GROUP = grp.getgrnam("router-policy-ipc").gr_gid
    k.USERS = {role: pwd.getpwnam("router-policy-" + role).pw_uid for role in k.USERS}
    base = k.BASE + Path("/work/counter.nft").read_text()
    k.provision({"schema": 1, "mode": "enforce", "installation": k.site()}, base=base)
    # Reinstall from the actual owner unit, with no residual test elements.
    run("nft", "flush", "ruleset")
    run("systemd-tmpfiles", "--create", "/usr/lib/tmpfiles.d/85-lanrith-additive.conf")
    copy(
        "/work/site/etc/router-policy-agent/reader-v1.json",
        k.CONF / "reader-v1.json",
        0o640,
    )
    os.chown(k.CONF / "reader-v1.json", 0, grp.getgrnam("router-policy-reader").gr_gid)
    for name in ("agent-v1.json", "profile-v1.json"):
        path = k.CONF / name
        os.chown(
            path,
            0,
            k.GROUP
            if name == "agent-v1.json"
            else grp.getgrnam("router-policy-helper").gr_gid,
        )
        path.chmod(0o640)
    for file in k.DATA.glob("*.json"):
        file.unlink()
    ctl("start", "router-policy-extension.service", COUNTER)
    probe(peers, 0, 4, 9000, False)
    # Verify the actual systemd socket credentials, process sandbox and
    # fixed nft command, including a caller with only freerad privileges.
    start = time.monotonic()
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(3)
        channel.connect("/run/lanrith-radius-replies.sock")
        uid = struct.unpack(
            "3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )[1]
        data = channel.makefile("rb").read(4097)
        print(
            "systemd counter",
            uid,
            round(time.monotonic() - start, 3),
            data[:410],
            flush=True,
        )
    observation = run(
        "setpriv",
        "--reuid=freerad",
        "--regid=freerad",
        "--init-groups",
        "/usr/lib/lanrith/radius-admission",
        "observe",
    )
    print("systemd admission observer", observation, flush=True)
    emit = service.evidence_source()
    k.initialize()
    ctl("start", "router-policy-start.target")
    wait_path(service.STATUS)
    wait_path(k.SOCK)
    time.sleep(0.8)
    active("helper", "reconcile", "collector", "reader", "facts")
    print("readiness", service.health().get("reason"), flush=True)
    require(not service.health()["clock_trusted"], "invalid initial clock accepted")
    probe(peers, 0, 4, 9000, False)
    print("T08 ordinary forwarding while installed workers await time", flush=True)
    check_leases()
    # The functional lab substitutes a controlled trusted clock and paired
    # synthetic samples only after observing the genuine unsynchronized path.
    ctl(
        "stop",
        "router-policy-facts.service",
        "router-policy-leases.service",
        "router-policy-reader.service",
    )
    service.wait_for(lambda h: h.get("collection_age_ms", 9999) < 1500)
    service.directory()
    service.wait_for(lambda h: h.get("reason") == "verified")
    probe(peers, 0, 4, 9000, False)
    service.begin(emit, 1)
    service.wait_for(
        lambda h: h.get("reason") == "verified" and h["report"]["contributions"] == 2
    )
    probe(peers, 0, 4, 9000, True)
    probe(peers, 0, 6, 9000, True)
    service.check_status()
    ctl("stop", "router-policy-helper.service")
    recovery = json.loads(run(k.PREFIX + "recover", "disable"))
    require(
        not recovery["armed"] and recovery["installation"]["outcome"] == "empty",
        "emergency proof",
    )
    ctl(
        "restart",
        "router-policy-reconcile.service",
        "router-policy-collector.service",
        "router-policy-helper.service",
    )
    service.wait_for(
        lambda status: (
            status["state"] == "disabled" and status["installation"] == "verified_empty"
        )
    )
    require(
        ctl(
            "show", "-p", "ExecMainStatus", "--value", "router-policy-reconcile.service"
        )
        == "0",
        "reconciler restart failed",
    )
    require(not Path(k.SOCK).exists(), "disarmed helper opened")
    # A stale receipt, even root-owned and syntactically valid, cannot
    # assert successful disablement after a reboot or a new owner.
    receipt = k.STORE / "withdrawn"
    proof = json.loads(receipt.read_bytes())
    for field, replacement in [
        ("boot", "unrelated-boot"),
        ("owner_revision", "f" * 64),
    ]:
        k.save(receipt, proof | {field: replacement})
        service.wait_for(lambda h: h["installation"] == "unverified")
        probe(peers, 0, 4, 9000, False)
        k.save(receipt, proof)
        service.wait_for(lambda h: h["state"] == "disabled")
    active("reconcile", "collector")
    probe(peers, 0, 4, 9000, False)
    require(
        not json.loads(run(k.PREFIX + "recover", "verify"))["armed"], "restart rearmed"
    )
    print(
        "T08 emergency withdrawal persisted across installed unit restart", flush=True
    )
    require(
        uid == 0 and "Tmp-String-7" in observation and "unverified" not in observation,
        ("no RADIUS proof", observation),
    )


def test():
    disposable()
    require(
        os.environ.get("POLICY_ISOLATED_TEST") == "yes"
        and Path("/proc/1/comm").read_text().strip() == "systemd",
        "systemd guest required",
    )
    try:
        with topology() as peers:
            boot(peers)
        print("POLICY_VM_PASS installed", flush=True)
    finally:
        if sys.exception() is not None:
            traceback.print_exc()
            subprocess.run(
                ["journalctl", "-n", "35", "--no-pager", "--output=cat"], check=False
            )
            subprocess.run(
                ["systemctl", "list-units", "--state=failed", "--no-pager"], check=False
            )
            print("POLICY_VM_FAIL", flush=True)
        sys.stdout.flush()
        os.sync()
        ctypes.CDLL(None).reboot(0x4321FEDC)


if __name__ == "__main__":
    test()
