"""T08 cold boots across an inert rollback with shared negative state only."""

import json
import os
import time
from pathlib import Path

from qualification import kernel as k
from qualification import service as s
from qualification.faults import empty, failure
from qualification.network import endpoint, mac, probe, require, run, topology

PROOF = Path("/var/lib/qualification.json")
RECOVER = k.PREFIX + "recover"
VOLUME = Path("/sys/block/vda")
PHASES = ("enforce", "inert", "restore")


def view():
    """Compare exact negative state, owner permissions and serial reservations."""
    return {
        str(path.relative_to(k.STORE)): [
            path.stat().st_uid,
            path.stat().st_gid,
            path.stat().st_mode,
            s.digest(path.read_bytes()),
        ]
        for path in sorted(k.STORE.rglob("*"))
        if path.is_file()
    }


def latest():
    return json.loads((k.STORE / "history/state").read_bytes())["state"]


def inspect(peers, expected):
    for version in (4, 6):
        probe(peers, 0, version, 9000, expected, source=42401)


def grants(count):
    s.wait_for(
        lambda h: h["reason"] == "verified" and h["report"]["contributions"] == count
    )


def stop(emit):
    emit("stop", {"admission_id": s.ID, "session_id": s.SESSION})


def install(peers):
    # No site or synchronised clock yet. Unconfigured executables are inert.
    for role, action in [
        ("reader", "serve"),
        ("collector", "serve"),
        ("collector", "reconcile"),
        ("helper", "serve"),
    ]:
        run(k.PREFIX + role, action)
    require(not view(), "unconfigured start wrote durable state")
    k.provision({"schema": 1, "mode": "enforce", "installation": k.site()})
    inspect(peers, False)
    k.initialize()
    emit = s.pending("enforce")
    with k.daemon("helper", "serve", k.SOCK), s.workers():
        s.directory(revision=10)
        grants(0)
        s.begin(emit, 1)
        grants(2)
        inspect(peers, True)
        s.directory(False, revision=11)
        grants(0)
        inspect(peers, False)
        stop(emit)
        s.wait_for(
            lambda h: h.get("bindings") == 0 and latest()["journal"]["cursor"] == 3
        )
        inspect(peers, False)
    run(RECOVER, "disable")
    require(not empty()["armed"], "disable failed")
    require(latest()["directory"]["revision"] == 11, "deleted group not committed")
    require(
        all(not row.get("continuous") for row in latest()["ownership"].values()),
        "live floor",
    )
    inspect(peers, False)


def inert(peers):
    # The previous image is a disabled stage. No extension, profile,
    # privilege or old policy interpreter is needed for forwarding.
    inert_policy = k.BASE.replace(" chain r3_fallback { }\n", "").replace(
        "  jump r3_fallback\n", ""
    )
    owner = Path("/etc/nftables.conf")
    owner.write_text(inert_policy)
    run("nft", "-f", str(owner))
    inspect(peers, False)
    require("r3_" not in run("nft", "list", "ruleset"), "active rollback extension")
    require(not (k.STORE / "armed").exists(), "rollback lost emergency disable")
    k.save(k.CONF / "agent-v1.json", {"schema": 1, "mode": "disabled"})
    for command in ("collector", "reader", "helper"):
        run(k.PREFIX + command, "serve")
    require(owner.read_text() == inert_policy, "ordinary policy changed")
    inspect(peers, False)


def restore(peers):
    old = latest()
    k.provision({"schema": 1, "mode": "enforce", "installation": k.site()})
    inspect(peers, False)
    require(not empty()["armed"], "cold boot reactivated the writer")
    require(
        failure(*k.args("helper", "serve")) == "writer_disabled",
        "disabled writer started",
    )
    with k.daemon("reconcile", "reconcile", s.STATUS):
        s.wait_for(lambda h: h.get("installation") == "unverified")
        require(s.health()["state"] != "disabled", "previous-boot receipt trusted")
        run(RECOVER, "disable")
        s.wait_for(
            lambda h: (
                h.get("state") == "disabled"
                and h.get("installation") == "verified_empty"
            )
        )
    inspect(peers, False)
    require(latest()["journal"] == old["journal"], "disarmed replay advanced")
    emit = s.pending("enforce")
    run(RECOVER, "arm", "--owner-revision", k.OWNER)
    with k.daemon("helper", "serve", k.SOCK), s.workers():
        require(
            old["journal"]["epoch"] in latest()["retired_journals"],
            "old origin not retired",
        )
        s.directory(revision=10, accept=False)
        inspect(peers, False)
        s.directory(False, revision=11)
        grants(0)
        # An old Class, even with a new timestamp on the same NAS, has
        # no authority in this boot. The session ID will be reused later.
        emit(
            "start",
            {
                "admission_id": s.ID,
                "session_id": s.SESSION,
                "attachment": "camera",
                "mac": mac(0),
                "vlan": 0,
                "addresses": [endpoint(0, 4), endpoint(0, 6)],
                "event_s": int(time.time()),
                "delay_s": 0,
                "session_s": 0,
            },
        )
        s.wait_for(lambda _: latest()["journal"]["cursor"] == 1)
        s.directory(revision=12)
        grants(0)
        inspect(peers, False)
        s.begin(emit, 1, nonce="7" * 32)
        grants(2)
        inspect(peers, True)
        stop(emit)
        s.wait_for(lambda _: latest()["journal"]["cursor"] == 4)
        grants(2)
        inspect(peers, True)
        s.directory(False, revision=13)
        grants(0)
        inspect(peers, False)
    run(RECOVER, "disable")
    require(not empty()["armed"], "recovery left a live writer")
    require(latest()["generation"] > old["generation"], "generation reuse")
    inspect(peers, False)


def check_boot(phase):
    identity = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    first = phase == PHASES[0]
    if first:
        require(not k.STORE.exists() and not PROOF.exists(), "nonempty first boot")
        prior = {"boots": []}
    else:
        prior = json.loads(PROOF.read_bytes())
        require(prior["state"] == view(), "unexpected persistent state change")
        require(
            prior["phase"] == PHASES[PHASES.index(phase) - 1], "unexpected boot order"
        )
    require(identity not in prior["boots"], "kernel failed to reboot")
    with topology() as peers:
        {"enforce": install, "inert": inert, "restore": restore}[phase](peers)
    if phase == "inert":
        require(view() == prior["state"], "rollback changed authoritative history")
    evidence = {"phase": phase, "boots": [*prior["boots"], identity], "state": view()}
    k.save(PROOF, evidence)
    print(
        json.dumps(
            {
                "test": "T08",
                "phase": phase,
                "kernel_boot": identity,
                "history_sha256": s.digest(s.encode(evidence["state"])),
            }
        ),
        flush=True,
    )


def main():
    cmdline = Path("/proc/cmdline").read_text().split()
    require(
        os.getpid() == 1
        and "lanrith.policy_test=disposable" in cmdline
        and Path("/suite").read_text() == "rollback"
        and os.listdir("/sys/class/net") == ["lo"],
        "disposable cold-boot guest required",
    )
    (phase,) = [
        arg.split("=", 1)[1] for arg in cmdline if arg.startswith("lanrith.phase=")
    ]
    require(phase in PHASES, "unknown boot phase")
    for driver in ("virtio_blk", "ext4"):
        run("modprobe", driver)
    for _ in range(70):
        if (VOLUME / "serial").is_file():
            break
        time.sleep(0.02)
    require(
        (VOLUME / "serial").read_text().strip() == "lr-test-state"
        and int((VOLUME / "size").read_text()) == 98_304,
        "unexpected test volume",
    )
    Path("/var/lib").mkdir(parents=True, exist_ok=True)
    run("mount", "-t", "ext4", "-o", "nodev,nosuid,noexec", "/dev/vda", "/var/lib")
    try:
        check_boot(phase)
    finally:
        os.sync()
        run("umount", "/var/lib")
    return phase
