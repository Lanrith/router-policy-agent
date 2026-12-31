"""Run authenticated evidence clients and Rust services in a disposable guest."""

import hashlib
import json
import os
import pwd
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from qualification import kernel as k
from qualification.network import endpoint, mac, probe, require, run, topology

DIRECTORY = "/run/router-policy-reconcile/directory.sock"
STATUS = "/run/router-policy-reconcile/status.sock"
ID = "2" * 32
SESSION = "4a1f"
RULE = {
    "id": "monitor",
    "direction": "from_device",
    "peer": {"network": "lan1"},
    "protocol": "udp",
    "ports": [9000],
    "reason": "synthetic monitoring",
}


def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def directory(enabled=True):
    records = {
        "devices": [dict(id="device-1", key=mac(0), mac=mac(0), active=True)],
        "groups": [
            dict(
                id="group-1",
                members=["device-1"],
                document={
                    "policy": encode({"schema_version": 3, "rules": [RULE]}).decode()
                },
            )
        ]
        if enabled
        else [],
    }
    snapshot = dict(
        schema=1,
        issuer="testing",
        started_ms=k.now()["utc_ms"],
        watermark=dict(authority="b" * 64, content=digest(encode(records))),
        records=records,
    )
    receipt = k.request(DIRECTORY, snapshot, k.USERS["reader"])
    require(receipt["accepted"], ("directory rejected", receipt))


def facts(sequence=1):
    # Use the owner sampler's schema. An expected VLAN in an Accept
    # cannot stand in for the actual untagged placement from accounting.
    start = k.now()
    proof = dict(
        network="lan0",
        mac=mac(0),
        generation=sequence,
        state="current",
        observed=dict(
            observed_ms=start["utc_ms"], valid_until_ms=start["utc_ms"] + 65000
        ),
    )
    claims = [
        dict(**proof, kind="dhcp", address=endpoint(0, 4)),
        dict(**proof, kind="authenticated_ipv6", address=endpoint(0, 6)),
    ]
    links = dict(verified=["lan0", "lan1"], assignments=[])
    k.save(
        k.DATA / "facts.json",
        dict(
            schema=2,
            topology_generation=1,
            before=dict(**links, sampled=start),
            addresses=claims,
            after=dict(**links, sampled=k.now()),
        ),
        k.GROUP,
    )


def evidence_source():
    sys.path.insert(0, "/work/usr/lib/lanrith")
    from lanrith.runtime.radius import journal

    if "lanrith-evidence:" not in Path("/etc/group").read_text():
        with Path("/etc/group").open("a") as file:
            file.write(f"lanrith-evidence:x:{k.GROUP}:freerad\n")
    journal.bootstrap({"clients": [{"name": "wired-switch"}]})

    # The real journal files are owned by freerad, even when the test
    # generator starts as the lab's root PID.
    def emit(kind, payload):
        try:
            os.setegid(journal.ROOT.stat().st_gid)
            os.seteuid(pwd.getpwnam("freerad").pw_uid)
            journal.append("wired-switch", {kind: payload}, k.now()["utc_ms"])
        finally:
            os.seteuid(0)
            os.setegid(0)

    return emit


def begin(emit, sequence):
    # NAS timestamps have whole-second granularity. Send an observation
    # later than both service starts without backdating the receipt.
    time.sleep(1.04)
    emit(
        "admission",
        dict(
            id=ID,
            mac=mac(0),
            device_key=mac(0),
            attachment="camera",
            placement="fixed",
            expected_network="lan0",
            upstream="accept",
            reject_action="reject",
            accepted=True,
            source="upstream",
        ),
    )
    emit(
        "start",
        dict(
            admission_id=ID,
            session_id=SESSION,
            attachment="camera",
            mac=mac(0),
            addresses=[endpoint(0, 4), endpoint(0, 6)],
            vlan=0,
            event_s=int(time.time()),
            delay_s=0,
            session_s=0,
        ),
    )
    facts(sequence)
    k.refresh()


def health():
    return k.request(STATUS, {"query": "health"}, 0)


def wait_for(target, timeout=6):
    end = time.monotonic() + timeout
    last = {}
    while time.monotonic() < end:
        k.refresh()
        facts()
        last = health()
        if target(last):
            return last
        time.sleep(0.08)
    raise AssertionError(("service readiness", last))


def history():
    return {p.name: digest(p.read_bytes()) for p in (k.STORE / "history").iterdir()}


@contextmanager
def workers():
    for name in ("directory", "collection", "status"):
        Path(f"/run/router-policy-reconcile/{name}.sock").unlink(missing_ok=True)
    with (
        k.daemon("reconcile", "reconcile", STATUS),
        k.daemon("collector", "serve") as collector,
    ):
        wait_for(lambda s: s.get("collection_age_ms", 10000) < 2000)
        yield collector


def pending(mode):
    cfg = dict(schema=1, mode=mode, installation=k.site())
    if mode == "shadow":
        del cfg["installation"]["migration"]
    k.save(k.CONF / "agent-v1.json", cfg)
    k.refresh()
    facts(1)
    return evidence_source()


def check_status():
    health_json = run(k.PREFIX + "status", "health")
    for marker in [ID, SESSION, mac(0), endpoint(0, 4), "group-1", "device-1"]:
        require(marker not in health_json, "private health field")
    report = json.loads(run(k.PREFIX + "status", "grants"))
    require(
        len(report["entries"]) == 2 and ID not in json.dumps(report), "detailed view"
    )
    try:
        k.request(STATUS, {"query": "grants"}, k.USERS["reader"])
    except (OSError, AssertionError):
        pass
    else:
        raise AssertionError("unauthorized reader viewed details")


def main():
    with topology() as peers:
        k.provision(dict(schema=1, mode="enforce", installation=k.site()))
        k.initialize()
        prior = history()
        k.save(k.CONF / "agent-v1.json", dict(schema=1, mode="disabled"))
        for role, action in [
            ("helper", "serve"),
            ("reader", "serve"),
            ("collector", "serve"),
            ("reconcile", "reconcile"),
        ]:
            run(*k.args(role, action))
        require(history() == prior, "disabled changed durable state")
        probe(peers, 0, 4, 9000, False)

        emit = pending("shadow")
        with workers():
            begin(emit, 1)
            directory()
            report = wait_for(
                lambda h: (
                    h.get("reason") == "predicted" and h["report"]["contributions"] == 2
                )
            )
            require(
                "submitted" not in report and "inspected" not in report,
                "shadow submitted",
            )
            check_status()
            probe(peers, 0, 4, 9000, False)
        require(history() == prior, "shadow changed durable state")
        print("T10 disabled and shadow isolation passed", flush=True)

        emit = pending("enforce")
        with k.daemon("helper", "serve", k.SOCK) as writer, workers() as collector:
            directory()
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 0
                )
            )
            probe(peers, 0, 4, 9000, False)
            begin(emit, 1)
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 2
                )
            )
            probe(peers, 0, 4, 9000, True)
            probe(peers, 0, 6, 9000, True)
            check_status()
            # Same binding and advanced session age may cross an existing
            # proposal without lending its newer timestamp to that proposal.
            proof = k.proposal(1, [])["position"]
            end = time.monotonic() + 1.05
            while time.monotonic() < end:
                facts()
                k.refresh()
                time.sleep(0.08)
            emit(
                "interim",
                dict(
                    admission_id=ID,
                    session_id=SESSION,
                    attachment="camera",
                    mac=mac(0),
                    vlan=0,
                    addresses=[endpoint(0, 4), endpoint(0, 6)],
                    event_s=int(time.time()),
                    delay_s=0,
                    session_s=1,
                ),
            )
            fence = "/run/router-policy-collector/continuity.sock"
            confirmation = k.request(fence, proof, k.USERS["helper"])
            require(
                confirmation and confirmation["cursor"] == proof["cursor"] + 1,
                "receipt confirmation",
            )
            try:
                k.request(fence, proof, k.USERS["reader"])
            except (OSError, AssertionError):
                pass
            else:
                raise AssertionError("unauthorized continuity request")
            probe(peers, 0, 4, 9000, True)
            directory(False)
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 0
                )
            )
            probe(peers, 0, 4, 9000, False)
            directory()
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 2
                )
            )
            probe(peers, 0, 4, 9000, True)
            t0 = time.monotonic()
            emit("stop", dict(admission_id=ID, session_id=SESSION))
            require(
                k.request(fence, proof, k.USERS["helper"]) is None,
                "unseen stop crossed fence",
            )
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 0
                ),
                2,
            )
            elapsed = time.monotonic() - t0
            require(elapsed < 2, ("stop propagation", elapsed))
            probe(peers, 0, 4, 9000, False)
            require(history() != prior, "missing enforce checkpoint")
            require(
                collector.poll() is None and writer.poll() is None, "service failure"
            )
            print(
                "T04 correlated accounting, LDAP withdrawal and Stop passed", flush=True
            )

        run(k.PREFIX + "recover", "verify")
        probe(peers, 0, 4, 9000, False)
    print("service checks passed", flush=True)
