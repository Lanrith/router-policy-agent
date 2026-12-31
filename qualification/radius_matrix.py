"""T12 paired admission decisions on wired ports and SSIDs, with a real control flow."""

import json
import shutil
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from qualification import access, service
from qualification import kernel as k
from qualification import radius as r
from qualification.network import probe, require, run, topology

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


def directory():
    entries = [(1, True), (14, False), (15, True)]
    devices = []
    for number, active in entries:
        mac = f"02:ab:cd:ef:00:{number:02d}"
        devices.append(
            {"id": f"d-{number:02d}", "key": mac, "mac": mac, "active": active}
        )
    group = {
        "id": "audit",
        "members": [d["id"] for d in devices],
        "document": {
            "policy": service.encode(
                {"schema_version": 3, "rules": [access.RULE]}
            ).decode()
        },
    }
    service.submit({"devices": devices, "groups": [group]})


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
            target=access.HOME,
        )


def exercise(policy, peers, data, lease, enforcing):
    run(r.MODULE, "bootstrap")
    with ExitStack() as stack:
        stack.enter_context(r.daemon(r.PROXY))
        stack.enter_context(r.daemon(r.UPSTREAM))
        if enforcing:
            k.initialize()
            stack.enter_context(k.daemon("helper", "serve", k.SOCK))
            stack.enter_context(k.daemon("reconcile", "reconcile", service.STATUS))
            stack.enter_context(access.sample(data))
            stack.enter_context(k.daemon("collector", "serve"))
            directory()
            access.wait(0)
            time.sleep(1.04)
        control = access.Session(policy, 5, "upstream")
        control.account(lease)
        if enforcing:
            access.wait(1)
        verified = time.monotonic()
        results = []
        for medium in ("wired", "wifi"):
            for index in range(7):
                for device in CASES:
                    if time.monotonic() - verified > 18:
                        control.account(lease, "Interim-Update")
                        if enforcing:
                            directory()
                            access.wait(1)
                        verified = time.monotonic()
                    results.append(exchange(policy, medium, index, device))
                verify_access(peers, lease, enforcing)
                print(
                    json.dumps(
                        {
                            "test": "T12",
                            "mode": "enforce" if enforcing else "stopped",
                            "scope": f"{medium}-{index}",
                            "cases": len(CASES),
                            "matched": True,
                        }
                    ),
                    flush=True,
                )
        control.account(lease, "Stop")
        if enforcing:
            access.wait(0)
        verify_access(peers, lease, False)
        return results


def main():
    policy = r.prepare(Path("/work/matrix"))
    shutil.copytree(
        "/work/installed/usr/lib/lanrith", "/usr/lib/lanrith", dirs_exist_ok=True
    )
    sys.path.insert(0, "/usr/lib/lanrith")
    with topology() as peers, r.reply_observer():
        data = access.connect(peers)
        data["topology"]["ports"] = [
            {
                "nas_id": scope["nas"],
                "attachment": name,
                "networks": sorted(scope["networks"]),
            }
            for name, scope in policy["scopes"].items()
        ]
        site = k.site()
        site["topology"] = data["topology"]
        k.provision(
            {"schema": 1, "mode": "enforce", "installation": site},
            "/work/access.nft",
            k.BASE,
            ["lan.1", "lan.22"],
        )
        with access.ordinary():
            home = access.acquire(peers[1], True)
            lease = access.acquire(peers[0])
            require(home[0] == access.HOME, "control address")
            baseline = exercise(policy, peers, data, lease, False)
            enforced = exercise(policy, peers, data, lease, True)
            require(baseline == enforced, "firewall service affected NAS admission")
        print(
            "T12",
            len(baseline),
            "paired fixed and dynamic admission checks passed",
            flush=True,
        )
