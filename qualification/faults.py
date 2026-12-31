"""Cut authorization during faults with independent TCP and UDP under observation."""

import json
import os
import signal
import socket
import struct
import subprocess
import time
from contextlib import contextmanager

from qualification import expiry
from qualification import kernel as k
from qualification.network import probe, require, run, topology
from qualification.service import evidence_source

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
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(4)
    try:
        os.setegid(k.GROUP)
        os.seteuid(k.USERS["reconcile"])
        sock.connect(k.SOCK)
    finally:
        os.seteuid(0)
        os.setegid(0)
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
