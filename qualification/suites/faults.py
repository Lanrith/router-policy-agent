"""Exercise service faults and boot recovery with independent traffic controls."""

import json
import os
import signal
import socket
import struct
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

from . import expiry, roles
from . import kernel as k
from . import service as s
from .network import endpoint, mac, measurement, probe, require, run, topology
from .service import evidence_source

RECOVER = k.PREFIX + "recover"


def failure(*args):
    result = subprocess.run(args, capture_output=True, check=False)
    require(result.returncode != 0, ("unexpected success", args[0]))
    return json.loads(result.stderr)["reason"]


def empty():
    report = json.loads(run(RECOVER, "verify"))
    require(report["installation"]["outcome"] == "empty", "inspection")
    return report


def accepted(peers, expected):
    probe(peers, 0, 4, 9000, expected, 0.14, 39101)
    probe(peers, 0, 6, 9010, True, 0.3, 39102)


@contextmanager
def frozen(process):
    process.send_signal(signal.SIGSTOP)
    pid, status = os.waitpid(process.pid, os.WUNTRACED)
    require(os.WIFSTOPPED(status) and pid == process.pid, "helper freeze")
    try:
        yield
    finally:
        process.send_signal(signal.SIGCONT)


def queue(update):
    data = json.dumps({"publish": update}).encode()
    sock = roles.connect(k.SOCK, k.USERS["reconcile"], k.GROUP)
    sock.sendall(struct.pack("!4sI", b"LRP1", len(data)) + data)
    sock.shutdown(socket.SHUT_WR)
    return sock


def rejected(stream, outcome="unverified"):
    with stream:
        magic, length = struct.unpack("!4sI", k.exact(stream, 8))
        require(magic == b"LRP1" and length <= 4096, "writer frame")
        report = json.loads(k.exact(stream, length))
        require(report["outcome"] == outcome, report)


def main():
    with topology() as peers:
        config = {"schema": 1, "mode": "enforce", "installation": k.site()}
        withdrawal_ms = 1_800
        config["installation"].update(
            nas_interval_ms=50_000,
            timing={
                "directory_ms": 22_000,
                "accounting_ms": 50_000,
                "lifetime_ms": 75_000,
                "withdrawal_ms": withdrawal_ms,
            },
        )
        k.provision(config)
        k.initialize()
        emit = evidence_source()
        accepted(peers, False)
        with k.daemon("helper", "serve", k.SOCK) as writer:
            # Pause between complete read and delivery. The stale proposal
            # still has time left on every deadline and no new journal
            # entries. The independent directory fence alone rejects it.
            with frozen(writer):
                stale = queue(k.proposal(1, [k.grant()]))
                k.mark_verified("e" * 64)
            rejected(stale, "superseded")
            accepted(peers, False)
            empty()
            print("T05 directory withdrawal fenced before delivery", flush=True)
            k.publish(1, [k.grant()])
            accepted(peers, True)
            require(
                failure(*k.args("helper", "serve")) == "writer_authority",
                "competing writer",
            )
            previous = k.proposal(2, [k.grant()])
            with frozen(writer):
                stale = queue(previous)
                start = time.monotonic()
                emit("stop", {"admission_id": "synthetic", "session_id": "obsolete"})
                time.sleep(
                    max(0, start + (withdrawal_ms + 10) / 1000 - time.monotonic())
                )
                accepted(peers, False)
                empty()
            rejected(stale)
            accepted(peers, False)
            k.publish(3, [k.grant()])
            accepted(peers, True)
            older = k.proposal(4, [k.grant()])
            emit("stop", {"admission_id": "synthetic", "session_id": "obsolete"})
            rejected(queue(older))
            accepted(peers, False)
            print("T05 freeze, guard and receipt fence passed", flush=True)

            k.publish(5, [k.grant()])
            accepted(peers, True)
            before = k.proposal(6, [k.grant()])
            writer.kill()
            writer.wait(timeout=4)
            disabled = json.loads(run(RECOVER, "disable"))
            require(
                not disabled["armed"] and not empty()["armed"], "unverified disable"
            )
            accepted(peers, False)

        require(
            failure(*k.args("helper", "serve")) == "writer_disabled",
            "writer restarted while disabled",
        )
        require(
            failure(RECOVER, "arm", "--owner-revision", "b" * 64)
            == "configuration_mismatch",
            "rollback",
        )
        require(not empty()["armed"], "rollback rearmed writer")
        run(RECOVER, "arm", "--owner-revision", k.OWNER)
        require(
            not (k.STORE / "withdrawn").exists(),
            "re-arming retained an old absence receipt",
        )
        with k.daemon("helper", "serve", k.SOCK):
            rejected(queue(before))
            accepted(peers, False)
            k.publish(7, [k.grant()])
            accepted(peers, True)
            expiry.exercise(peers, first=8, withdrawal_ms=withdrawal_ms)
            # Obstruct persistence of the final receipt. The command must
            # fail visibly while still trying the independent kernel path.
            blocked = k.STORE / "withdrawn"
            blocked.mkdir()
            require(failure(RECOVER, "disable") == "writer_authority", "false success")
            require(not empty()["armed"], "failed receipt prevented withdrawal")
            accepted(peers, False)
            blocked.rmdir()
            run(RECOVER, "disable")

        empty()
        require(not (k.STORE / "armed").exists(), "disabled interlock")
        for mode in ("disabled", "shadow"):
            k.save(
                k.CONF / "agent-v1.json",
                {"schema": 1, "mode": mode, "installation": config["installation"]},
            )
            accepted(peers, False)
        print(
            "T08 dead writer, emergency withdrawal, stale re-enable and mode transitions passed",
            flush=True,
        )


PROOF = Path("/var/lib/qualification.json")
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
    s.verified(count)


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
    measurement(
        test="T08",
        phase=phase,
        kernel_boot=identity,
        history_sha256=s.digest(s.encode(evidence["state"])),
    )


def rollback():
    """Exercise one measured cold boot of a shared, temporary volume."""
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
