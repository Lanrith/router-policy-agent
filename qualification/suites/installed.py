"""Check the owner declaration and the generated systemd installation."""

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
from pathlib import Path

from qualification import diagnostics

from . import kernel as k
from . import service
from .network import probe, require, run, topology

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
ExecStart=/usr/bin/python3 -u -m qualification.suites.installed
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


def wait_status():
    """Type=exec can return before the new process replaces a stale socket."""
    for _ in range(75):
        try:
            service.health()
            return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.08)
    raise AssertionError("status socket did not become ready")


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
        require(0 < len(data) <= 4096, "counter response size")
        print(
            "counter elapsed ms", round((time.monotonic() - start) * 1000), flush=True
        )
    observation = run(
        "setpriv",
        "--reuid=freerad",
        "--regid=freerad",
        "--init-groups",
        "/usr/lib/lanrith/radius-admission",
        "observe",
    )
    emit = service.evidence_source()
    k.initialize()
    ctl("start", "router-policy-start.target")
    wait_status()
    wait_path(k.SOCK)
    time.sleep(0.8)
    active("helper", "reconcile", "collector", "reader", "facts")
    if Path("/usr/lib/systemd/system/router-policy-clock.service").is_file():
        active("clock")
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
    service.verified(2)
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
    wait_status()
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
        "no observer proof",
    )


def test():
    disposable()
    require(
        os.environ.get("POLICY_ISOLATED_TEST") == "yes"
        and Path("/proc/1/comm").read_text().strip() == "systemd",
        "systemd guest required",
    )
    try:
        with diagnostics.watch_threads(), topology() as peers:
            boot(peers)
        print("POLICY_VM_PASS installed", flush=True)
    finally:
        if (error := sys.exception()) is not None:
            diagnostics.report(error)
            print("POLICY_VM_FAIL", flush=True)
        sys.stdout.flush()
        os.sync()
        ctypes.CDLL(None).reboot(0x4321FEDC)


SITE = Path("/work/site")
CONFIG = SITE / "etc/router-policy-agent/agent-v1.json"
READER = CONFIG.with_name("reader-v1.json")
RULESET = SITE / "usr/lib/lanrith-build/additive-shadow.nft"
SHADOW = SITE / "etc/nftables.conf"
EXTENSION = SITE / "usr/share/lanrith/policy-v3.nft"


def inspect(*command):
    return json.loads(subprocess.check_output(command))


def review():
    original = json.loads((SITE / "review.json").read_bytes())
    path = Path("/run/review.json")
    command = ["router-policy-check", "preview", path]
    path.write_text(json.dumps(original))
    report = inspect(*command)
    require(inspect(*command) == report, "repeatable review")
    require(
        report["newly_reachable"] == 1 and report["owner_rules_changed"] is False,
        "reachability",
    )
    after = report["admission_after"]
    policies = {scope["name"]: scope for scope in after["scopes"]}
    for name, admits in (
        ("fixed", True),
        ("wifi-guest", True),
        ("camera", False),
        ("wifi-camera", False),
    ):
        row = policies[name]
        rejection = row["on_verified_reject"]
        require(
            rejection["disabled_account"] == ("accept_local" if admits else "reject"),
            "reject action",
        )
        require(rejection["grant_eligible"] is False, "local admission supplies grants")
        require(
            ("disabled_account_can_join" in row["warnings"]) == admits,
            "disabled-account risk",
        )
    require(
        policies["wifi-guest"]["on_verified_reject"]["ordinary_networks_to_review"]
        == ["devices"],
        "local network",
    )
    require(after["ordinary_access"]["default"] == "deny", "baseline access")
    require(
        all(after["configured_services"]["devices"].values()),
        "ordinary service preview",
    )

    # A broad but dormant rule is still an owner decision.
    sample = original["records"]["groups"][0]
    sample["members"] = []
    sample["document"]["policy"] = json.dumps(
        {
            "schema_version": 3,
            "rules": [
                {
                    "id": "wide",
                    "direction": "to_device",
                    "protocol": "all",
                    "peer": {"internet": True},
                    "reason": "migration fixture",
                }
            ],
        }
    )
    for scope in original["inventory"]["scopes"]:
        scope.update(supplies_selector=False, has_cache_proof=False)
    path.write_text(json.dumps(original))
    changed = inspect(*command)
    require(changed["preview_sha256"] != report["preview_sha256"], "stale digest")
    require(
        changed["newly_reachable"] == 0 and changed["risk_count"] == 1, "dormant policy"
    )
    require(
        set(changed["risks"][0]["warnings"]) == {"internet_ingress", "all_protocols"},
        "missing risks",
    )
    require(len(changed["missing_selectors"]) == 4, "missing selectors")
    require(
        any(
            "missing_fixed_port_proof" in scope["warnings"]
            for scope in changed["admission_after"]["scopes"]
        ),
        "cache proof",
    )
    original["admission"]["scopes"]["fixed"]["networks"]["devices"] = 23
    path.write_text(json.dumps(original))
    require(
        subprocess.run(command, capture_output=True, check=False).returncode != 0,
        "mismatched VLAN accepted",
    )
    print(
        "T10 T12 migration, local access, prior restrictions and dormant policy checks passed",
        flush=True,
    )


def owner():
    """Verify owner policy and migration before starting the installed roles."""
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "isolated suite only",
    )
    require(os.listdir("/sys/class/net") == ["lo"], "network isolation")
    review()
    result = inspect("router-policy-check", "config", CONFIG)
    require(result["mode"] == "shadow", "mode")
    provider = inspect("router-policy-check", "provider", READER)
    config = json.loads(CONFIG.read_bytes())["installation"]
    require(config["directory_authority"] == provider["authority"], "reader authority")
    facts = json.loads((EXTENSION.parent / "policy-evidence-v1.json").read_bytes())
    interfaces = facts["interfaces"]
    flags = []
    for iface in interfaces:
        run("ip", "link", "add", iface, "type", "dummy")
        flags.extend(["--interface", iface])
    require("r3_" not in SHADOW.read_text(), "active hook in shadow")
    run("nft", "-c", "-f", str(SHADOW))
    run("nft", "-f", str(RULESET))
    run("nft", "-f", str(EXTENSION))
    observed = inspect("router-policy-profile", "inspect")
    inputs = ["--config", CONFIG, "--ruleset", RULESET, "--extension", EXTENSION]
    seal = inspect(
        "router-policy-profile",
        "compile",
        *inputs,
        *flags,
        "--kernel-sha256",
        observed["kernel_sha256"],
    )
    profile = Path("/run/owner-profile.json")
    profile.write_text(json.dumps(seal))
    require(
        inspect("router-policy-profile", "verify", *inputs, "--profile", profile)
        == seal,
        "profile",
    )
    require(seal["owner_revision"] == config["owner_revision"], "revision")
    run("nft", "add", "chain", "inet", "lanrith", "test_drift")
    require(
        inspect("router-policy-profile", "inspect")["kernel_sha256"]
        != observed["kernel_sha256"],
        "drift",
    )
    print("PASS reviewed owner profile, provider, ruleset and live drift")


if __name__ == "__main__":
    test()
