"""Run authenticated evidence clients and Rust services in a disposable guest."""

import hashlib
import json
import pwd
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Lock

from qualification import kernel as k
from qualification import roles
from qualification.network import endpoint, mac, probe, require, run, topology

DIRECTORY = "/run/router-policy-reconcile/directory.sock"
STATUS = "/run/router-policy-reconcile/status.sock"
ID = f"{1:016x}" + "2" * 32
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


def groups(entries):
    return {
        "devices": [{"id": "device-1", "key": mac(0), "mac": mac(0), "active": True}],
        "groups": [
            {
                "id": f"group-{index:03}",
                "members": ["device-1"],
                "document": {
                    "policy": encode(
                        {"schema_version": 3, "rules": [dict(RULE, ports=[port])]}
                    ).decode()
                },
            }
            for index, port in entries
        ],
    }


def directory(enabled=True, count=1, *, revision=None, accept=True):
    records = groups((index, 9000) for index in range(1, count + 1) if enabled)
    submit(records, revision=revision, accept=accept)


def submit(records, *, revision=None, accept=True):
    started = k.now()
    snapshot = {
        "schema": 1,
        "issuer": "testing",
        "started_ms": started["utc_ms"],
        "watermark": {"authority": "b" * 64, "content": digest(encode(records))},
        "records": records,
    }
    watermark = snapshot["watermark"]
    if revision is not None:
        watermark["revision"] = revision
    k.mark_verified(
        digest(
            encode(
                [
                    snapshot["issuer"],
                    snapshot["started_ms"],
                    watermark["authority"],
                    watermark.get("revision"),
                    watermark["content"],
                ]
            )
        )
    )
    frame = {
        "schema": 1,
        "started": started,
        "completed": k.now(),
        "snapshot": snapshot,
    }
    receipt = k.request(DIRECTORY, frame, k.USERS["reader"])
    require(
        receipt["accepted"] is accept, ("unexpected directory receipt", receipt, accept)
    )


def facts(sequence=1, *, additional=()):
    # Use the owner sampler's schema. An expected VLAN in an Accept
    # cannot stand in for the actual untagged placement from accounting.
    start = k.now()
    proof = {
        "network": "lan0",
        "mac": mac(0),
        "generation": sequence,
        "state": "current",
        "observed": {
            "observed_ms": start["utc_ms"],
            "valid_until_ms": start["utc_ms"] + 65000,
        },
    }
    claims = [
        dict(**proof, kind="dhcp", address=endpoint(0, 4)),
        dict(**proof, kind="authenticated_ipv6", address=endpoint(0, 6)),
    ]
    claims.extend(
        proof
        | {"kind": "dhcp", "network": network, "mac": address_mac, "address": address}
        for network, address_mac, address in additional
    )
    links = {"verified": ["lan0", "lan1"], "assignments": []}
    k.save(
        k.DATA / "facts.json",
        {
            "schema": 2,
            "topology_generation": 1,
            "before": dict(**links, sampled=start),
            "addresses": claims,
            "after": dict(**links, sampled=k.now()),
        },
        k.GROUP,
    )


_sampling = Lock()


def refresh(sequence=1):
    # A foreground readiness check can overlap the periodic sampler.
    # Keep each sample ordered, including the temporary files it replaces.
    with _sampling:
        k.refresh()
        facts(sequence)


@contextmanager
def samples():
    """Model the owner's clock, route and lease sampler during slow CLI calls."""
    stop = Event()

    def produce():
        while not stop.wait(0.12):
            refresh()

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(produce)
        try:
            yield
        finally:
            stop.set()
            task.result(timeout=2)


def evidence_source():
    sys.path.insert(0, "/work/usr/lib/lanrith")
    from lanrith.runtime.radius import journal

    if "lanrith-evidence:" not in Path("/etc/group").read_text():
        with Path("/etc/group").open("a") as file:
            file.write(f"lanrith-evidence:x:{k.GROUP}:freerad\n")
    journal.bootstrap({"clients": [{"name": "wired-switch"}]})

    # The real journal files are owned by freerad, even when the test
    # generator starts as the lab's root PID.
    append = roles.emitter(pwd.getpwnam("freerad").pw_uid, journal.ROOT.stat().st_gid)

    def emit(kind, payload=None):
        event = kind if payload is None else {kind: payload}
        return append(event, k.now()["utc_ms"])

    return emit


def begin(emit, sequence, *, nonce=ID[16:]):
    # NAS timestamps have whole-second granularity. Send an observation
    # later than both service starts without backdating the receipt.
    time.sleep(1.04)
    token = emit(
        "admission",
        {
            "id": nonce,
            "mac": mac(0),
            "device_key": mac(0),
            "attachment": "camera",
            "placement": "fixed",
            "expected_network": "lan0",
            "upstream": "accept",
            "reject_action": "reject",
            "accepted": True,
            "source": "upstream",
        },
    )
    require(token is not None, "missing admission receipt")
    started = int(time.time())
    emit(
        "start",
        {
            "admission_id": token,
            "session_id": SESSION,
            "attachment": "camera",
            "mac": mac(0),
            "addresses": [endpoint(0, 4), endpoint(0, 6)],
            "vlan": 0,
            "event_s": started,
            "delay_s": 0,
            "session_s": 0,
        },
    )
    refresh(sequence)
    return started


def health():
    return k.request(STATUS, {"query": "health"}, 0)


def wait_for(target, timeout=6, *, draining=False):
    end = time.monotonic() + timeout
    last = {}
    while time.monotonic() < end:
        refresh()
        try:
            last = health()
        except BlockingIOError:
            # Closed clients stay in the listen queue until accepted.
            # Only the post-overload check expects a full backlog.
            if not draining:
                raise
            time.sleep(0.02)
            continue
        draining = False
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
    cfg = {"schema": 1, "mode": mode, "installation": k.site()}
    if mode == "shadow":
        del cfg["installation"]["migration"]
    k.save(k.CONF / "agent-v1.json", cfg)
    refresh(1)
    return evidence_source()


def check_status():
    health_json = run(k.PREFIX + "status", "health")
    for marker in [ID, SESSION, mac(0), endpoint(0, 4), "group-001", "device-1"]:
        require(marker not in health_json, "private health field")
    report = json.loads(run(k.PREFIX + "status", "grants"))
    require(
        len(report["entries"]) == 2 and ID not in json.dumps(report), "detailed view"
    )
    joins = run(k.PREFIX + "status", "admissions")
    require(ID not in joins and SESSION not in joins, "admission correlation secret")
    admission = json.loads(joins)["entries"][0]
    require(
        admission["eligible"]
        and admission["verified_network"] == "lan0"
        and admission["contributors"] == 2,
        ("eligibility", admission),
    )
    require(
        all(entry["observed_match"] == "unknown" for entry in report["entries"]),
        "imagined packet match",
    )
    try:
        k.request(STATUS, {"query": "grants"}, k.USERS["reader"])
    except (OSError, AssertionError):
        pass
    else:
        raise AssertionError("unauthorized reader viewed details")


def comparison():
    flow = {
        "source": k.grant()["endpoint"],
        "destination": k.grant(index=1)["endpoint"],
        "transport": {"udp": {"source": 34422, "destination": 9000}},
    }
    cases = [
        {
            "name": label,
            "flow": flow,
            "previously_allowed": label == "allow",
            "independent": [label],
            "path_verified": True,
            "translations": [],
        }
        for label in ["unmatched", "allow", "deny"]
    ]
    document = {"schema": 1, "owner_revision": k.OWNER, "cases": cases}
    path = Path("/run/compare.json")
    k.save(path, document)
    diff = json.loads(run(k.PREFIX + "status", "compare", str(path)))
    first, overlap, veto = diff["entries"]
    require(
        first["newly_reachable"] and first["basis"] == "dynamic", ("predicted", diff)
    )
    require(
        overlap["static_overlap"]
        and veto["blocked_subset"]
        and not veto["predicted_allowed"],
        "independent policy",
    )
    k.save(path, cases[0])
    explanation = json.loads(run(k.PREFIX + "status", "explain", str(path)))
    require(
        explanation["matching_contributions"][0]["group"] == "group-001"
        and explanation["packet_observation"] == "unknown",
        "explanation",
    )
    document["owner_revision"] = "d" * 64
    bad = k.request(STATUS, {"query": "compare", "input": document}, 0)
    require(bad.get("restart") and bad.get("error") == "owner_revision", "owner pin")
    return diff["entries"]


def pages_and_outage():
    directory(count=21)
    wait_for(lambda h: h["report"]["contributions"] == 42)
    first = k.request(STATUS, {"query": "grants"}, 0)
    require(first["truncated"] and len(first["entries"]) == 32, "diagnostic page bound")
    request = {"query": "grants", "cursor": first["next"]}
    last = k.request(STATUS, request, 0)
    require(not last["truncated"] and len(last["entries"]) == 10, "end of page")
    response = k.request(
        "/run/router-policy-reconcile/reader-progress.sock",
        {
            "reason": {"directory": "tls"},
            "consecutive": 1,
            "attempt_ms": k.now()["utc_ms"],
            "retry_boot_ms": k.now()["boot_ms"] + 1000,
        },
        k.USERS["reader"],
    )
    require(response["accepted"], "reader notification")
    status = health()
    require(
        status["state"] == "degraded"
        and status["retry_ms"] <= 1000
        and status["report"]["contributions"] == 42,
        "provider failure was hidden",
    )
    directory()
    wait_for(lambda h: h["report"]["contributions"] == 2 and "reader_failure" not in h)
    require(k.request(STATUS, request, 0).get("restart"), "stale cursor")
    for invalid in [{"query": "health", "withdraw": True}, {"query": "withdraw"}]:
        try:
            k.request(STATUS, invalid, 0)
        except (OSError, AssertionError):
            continue
        raise AssertionError("accepted mutation on read-only socket")


def verify_ledger(peers, retired):
    # The two probes each included an independent positive control with
    # verified request and reply. A residual record is never a delivery.
    start = k.now()["boot_ms"]
    for version in [4, 6]:
        probe(peers, 0, version, 9000, not retired)
    k.save(
        k.DATA / "canaries.json",
        {
            "schema": 1,
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "owner_revision": k.OWNER,
            "start_ms": start,
            "end_ms": k.now()["boot_ms"],
            "sent": 2,
            "delivered": 2,
            "replied": 2,
        },
    )
    end = time.monotonic() + 3
    failures = {}
    while time.monotonic() < end:
        refresh()
        view = json.loads(run(k.PREFIX + "status", "health"))
        category = view.get("flow_ledger_error", "unavailable")
        if category not in (
            "writer_generation",
            "writer_contract",
            "writer_readback",
            "writer_inspection_timeout",
            "owner_contract",
        ):
            category = "other"
        failures[category] = failures.get(category, 0) + 1
        if view["orphaned_flows"] != "unknown":
            require(view["canaries"]["state"] == "pass", "independent control")
            tracking = view["connection_tracking"]
            require(
                tracking["supported"]
                and tracking["total"] > 0
                and tracking["total"] + tracking["free"] == tracking["capacity"]
                and tracking["dynamic_ceiling"] + tracking["ordinary_reserve"]
                <= tracking["capacity"],
                "unverified connection capacity",
            )
            require(
                view["flow_ledger"]["records"] == 2
                and view["orphaned_flows"] == (2 if retired else 0),
                ("ledger", view["flow_ledger"]),
            )
            return
        time.sleep(0.04)
    print(json.dumps({"missing_ledger": failures}), flush=True)
    raise AssertionError("missing flow accounting")


def paused_writer(writer):
    from qualification.faults import frozen

    with frozen(writer):
        start = time.monotonic()
        pending = wait_for(lambda h: h["reason"] == "publication_pending", timeout=1.35)
        require(
            pending["state"] == "unverified"
            and pending["installation"] == "unverified",
            "stalled write reported as installed",
        )
        busy = k.request(STATUS, {"query": "grants"}, 0)
        require(busy == {"error": "writer_pending", "retry": True}, "stale details")
        require(time.monotonic() - start < 1.8, "diagnostics stalled")
        details = subprocess.Popen(
            [k.PREFIX + "status", "grants"], stdout=subprocess.PIPE
        )
        time.sleep(0.075)
    with details:
        data, _ = details.communicate(timeout=2)
        require(
            details.returncode == 0 and json.loads(data)["entries"] == [],
            "pending detail retry",
        )
    wait_for(lambda h: h["reason"] == "verified")
    print("T10 pending writer reported promptly without a false receipt", flush=True)


def interrupted_directory(peers):
    # A new complete read exists, but delivery to the reconciler is
    # stalled. Keep every other input fresh past the 2 s hard limit.
    # An earlier snapshot must never renew this installation.
    k.mark_verified("f" * 64)
    time.sleep(2.01)
    for version in (4, 6):
        probe(peers, 0, version, 9000, False)
    report = health()
    require(report["installation"] != "verified", "stale directory verified")
    require(report["collection_age_ms"] < 1500, "collection unexpectedly stalled")
    directory()
    wait_for(lambda h: h["reason"] == "verified" and h["report"]["contributions"] == 2)
    probe(peers, 0, 4, 9000, True)
    print("T05 stalled directory delivery could not renew a stale grant", flush=True)


@contextmanager
def occupied_diagnostics():
    """Fill the private test service's bounded read-only operator queue."""
    clients = []
    try:
        for _ in range(16):
            client = socket.socket(socket.AF_UNIX)
            clients.append(client)
            client.setblocking(False)
            try:
                client.connect(STATUS)
            except BlockingIOError:
                break
        else:
            raise AssertionError("unbounded diagnostic queue")
        yield
    finally:
        for client in clients:
            client.close()


def overload(peers):
    """Apply a complete withdrawal even when none of the additions fit."""
    submit(groups([(1, 9000), (2, 9003)]))
    wait_for(lambda h: h["report"]["contributions"] == 4 and h["reason"] == "verified")
    probe(peers, 0, 4, 9003, True, source=48220)
    # Two addresses per group. The old group 2 is absent, group 1 stays
    # unchanged and the new groups exceed the 1,024 contribution budget.
    over = groups([(1, 9000), *((i, 9004) for i in range(3, 515))])
    refresh()
    with occupied_diagnostics():
        start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        submit(over)
        probe(peers, 0, 4, 9003, False, 0.12, 48220)
        elapsed = time.clock_gettime_ns(time.CLOCK_BOOTTIME) - start
        require(elapsed < 2_000_000_000, "late overloaded withdrawal")
        probe(peers, 0, 4, 9004, False, 0.12, 48221)
        probe(peers, 0, 4, 9000, True, 0.12, 48222)
    wait_for(
        lambda h: (
            h["reason"] == "capacity"
            and h["report"]["overflow"]
            and h["report"]["contributions"] == 2
        ),
        draining=True,
    )
    probe(peers, 0, 6, 9004, False, 0.12, 48221)
    probe(peers, 0, 6, 9000, True, 0.12, 48222)
    directory()
    wait_for(lambda h: h["reason"] == "verified" and not h["report"]["overflow"])
    print(
        json.dumps({"test": "T11", "step": "overload", "withdrawal_bound_ns": elapsed}),
        flush=True,
    )


def blocked_consumer():
    client = socket.socket(socket.AF_UNIX)
    client.settimeout(1)
    client.connect(STATUS)
    # Hold the service open with an incomplete request. Its independent
    # timeout must not prevent a withdrawal or touch any proof.
    client.sendall(struct.pack("!4sI", b"LRP1", 100) + b"{")
    return client


def main():
    with topology() as peers:
        k.provision({"schema": 1, "mode": "enforce", "installation": k.site()})
        k.initialize()
        prior = history()
        k.save(k.CONF / "agent-v1.json", {"schema": 1, "mode": "disabled"})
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
        with samples(), workers():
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
            expected = comparison()
            pages_and_outage()
            probe(peers, 0, 4, 9000, False)
        require(history() == prior, "shadow changed durable state")
        print("T10 disabled and shadow isolation passed", flush=True)

        emit = pending("enforce")
        with (
            k.daemon("helper", "serve", k.SOCK) as writer,
            samples(),
            workers() as collector,
        ):
            directory()
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 0
                )
            )
            probe(peers, 0, 4, 9000, False)
            paused_writer(writer)
            begin(emit, 1)
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 2
                )
            )
            verify_ledger(peers, False)
            check_status()
            require(comparison() == expected, "shadow/enforce disagreement")
            # Same binding and advanced session age may cross an existing
            # proposal without lending its newer timestamp to that proposal.
            proof = k.position()
            time.sleep(1.05)
            emit(
                "interim",
                {
                    "admission_id": ID,
                    "session_id": SESSION,
                    "attachment": "camera",
                    "mac": mac(0),
                    "vlan": 0,
                    "addresses": [endpoint(0, 4), endpoint(0, 6)],
                    "event_s": int(time.time()),
                    "delay_s": 0,
                    "session_s": 1,
                },
            )
            fence = "/run/router-policy-collector/continuity.sock"
            confirmation = k.request(fence, proof, k.USERS["helper"])
            require(
                confirmation
                and confirmation["unchanged"]["cursor"] == proof["cursor"] + 1,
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
            verify_ledger(peers, True)
            directory()
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 2
                )
            )
            probe(peers, 0, 4, 9000, True)
            interrupted_directory(peers)
            overload(peers)
            blocked = blocked_consumer()
            t0 = time.monotonic()
            emit("stop", {"admission_id": ID, "session_id": SESSION})
            require(
                k.request(fence, proof, k.USERS["helper"]) == {"superseded": {}},
                "unseen stop crossed fence",
            )
            wait_for(
                lambda s: (
                    s.get("reason") == "verified" and s["report"]["contributions"] == 0
                ),
                2,
            )
            elapsed = time.monotonic() - t0
            blocked.close()
            require(elapsed < 2, ("stop propagation", elapsed))
            row = k.request(STATUS, {"query": "admissions"}, 0)["entries"][0]
            require(
                not row["eligible"]
                and row["reason"] == "retired"
                and "last_invalidation" in row,
                ("stop not attributed", row),
            )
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
