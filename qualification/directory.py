"""T03 real OpenLDAP changes through the reader, reconciler and forwarding path."""

import json
import os
import shutil
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from qualification import kernel as k
from qualification import providers as p
from qualification import service
from qualification.network import isolated, probe, require, run, topology

CREDENTIALS = Path("/run/credentials/router-policy-reader.service")
RUNTIME = Path("/work/openldap")
GROUP = f"cn=g2,ou=groups,{p.DOMAIN}"
OTHER = f"cn=g3,ou=groups,{p.DOMAIN}"
DEVICE = f"uid=device2,ou=users,{p.DOMAIN}"


def credential(path, name):
    CREDENTIALS.mkdir(parents=True, exist_ok=True)
    target = CREDENTIALS / name
    tmp = CREDENTIALS / "rotation"
    shutil.copyfile(path, tmp)
    tmp.chmod(0o400)
    os.chown(tmp, k.USERS["reader"], k.GROUP)
    tmp.replace(target)


@contextmanager
def samples():
    stop = threading.Event()

    def refresh():
        while not stop.wait(0.12):
            k.refresh()
            service.facts()

    task = threading.Thread(target=refresh, daemon=True)
    task.start()
    try:
        yield
        require(task.is_alive(), "evidence producer")
    finally:
        stop.set()
        task.join(2)


def wait(peers, label, count, change=None, invalid=0):
    started = time.monotonic()
    if change:
        change()
    visible = k.now()["utc_ms"]
    until = started + 9
    while time.monotonic() < until:
        health = service.health()
        if (
            health.get("last_directory_ms", 0) >= visible
            and health.get("installation") == "verified"
            and health["report"]["contributions"] == count
            and health["report"]["invalid_groups"] == invalid
        ):
            break
        time.sleep(0.08)
    else:
        raise AssertionError(("directory refresh", label, health))
    for version in [4, 6]:
        probe(peers, 0, version, 9000, count > 0, source=37000 + version)
    print(
        "T03",
        label,
        "verified",
        count,
        "contributions in ms",
        round(1000 * (time.monotonic() - started)),
        flush=True,
    )


def identities():
    records = json.loads(run(k.PREFIX + "status", "grants"))["entries"]
    return sorted(
        (
            x["issuer"],
            x["device_id"],
            x["group"],
            x["rule"],
            x["revision"],
            x["episode"],
        )
        for x in records
    )


def exercise(path, peers):
    def modify(dn, action):
        return lambda: p.ldap(
            path, "ldapmodify", f"dn: {dn}\nchangetype: modify\n{action}\n"
        )

    def replace(dn, key, value):
        return modify(dn, f"replace: {key}\n{key}: {value}")

    def delete(dn):
        return lambda: p.ldap(path, "ldapmodify", f"dn: {dn}\nchangetype: delete\n")

    renamed = f"cn=renamed,ou=groups,{p.DOMAIN}"
    with k.daemon("reader", "serve"):
        wait(peers, "initial direct membership", 2)
        first = identities()
        wait(
            peers,
            "group rename",
            2,
            lambda: p.ldap(
                path,
                "ldapmodify",
                f"dn: {GROUP}\nchangetype: modrdn\nnewrdn: cn=renamed\ndeleteoldrdn: 1\n",
            ),
        )
        require(first == identities() and len(first) == 2, "stable LDAP group identity")
        # The nested link remains a link to a group, even though that
        # group has a policy and contains the device directly.
        wait(peers, "nested membership ignored", 2, replace(OTHER, "member", renamed))
        wait(peers, "direct overlap", 4, replace(OTHER, "member", DEVICE))
        wait(
            peers,
            "invalid group isolated",
            2,
            modify(renamed, "add: description\ndescription: malformed"),
            1,
        )
        wait(peers, "delete last valid group", 0, delete(OTHER), 1)
        wait(
            peers,
            "repair group without re-login",
            2,
            replace(renamed, "description", json.dumps(p.RULE)),
        )
        wait(peers, "inactive identity", 0, replace(DEVICE, "description", "FALSE"))
        wait(peers, "reactivate", 2, replace(DEVICE, "description", "TRUE"))
        previous = service.health()["last_directory_ms"]
        # A failed bind must not slide the last good directory timestamp.
        password = p.secret(path / "bind")
        credential(path / "bind", "bind-password")
        end = time.monotonic() + 8
        while time.monotonic() < end:
            health = service.health()
            if health.get("reader_failure"):
                require(
                    health["last_directory_ms"] == previous
                    and health["state"] == "degraded",
                    "failed read advanced evidence",
                )
                break
            time.sleep(0.05)
        else:
            raise AssertionError("missing reader failure")
        wait(peers, "credential rotation", 2, replace(p.USER, "userPassword", password))
        wait(peers, "device deletion", 0, delete(DEVICE))


@contextmanager
def fixture():
    """Expose only loopback LDAPS to the real Rust reader in this guest."""
    isolated()
    os.environ["PATH"] = str(RUNTIME / "bin") + ":" + os.environ["PATH"]
    p.ROOT = RUNTIME
    p.READER = Path(k.PREFIX + "reader")
    with TemporaryDirectory(dir="/run") as tmp:
        path = Path(tmp)
        with p.openldap(path, RUNTIME) as config:
            config.update(timeout_ms=2800, page_size=2)
            yield path, config


def setup(site, path, config, *, interval=3000):
    site.update(
        issuer=config["issuer"],
        directory_authority=p.check(path, config, (3, 3, 0)),
        timing={"directory_ms": interval, "read_ms": 2800, "source_lag_ms": 0},
    )


def install(path, config):
    k.save(k.CONF / "reader-v1.json", config, k.GROUP)
    credential(path / "ca.pem", "ca.pem")
    credential(path / "bind", "bind-password")


def main():
    with fixture() as (path, config), topology() as peers:
        site = k.site()
        setup(site, path, config)
        k.provision({"schema": 1, "mode": "enforce", "installation": site})
        k.initialize()
        install(path, config)
        emit = service.evidence_source()
        with k.daemon("helper", "serve", k.SOCK), service.workers():
            service.begin(emit, 1)
            with samples():
                exercise(path, peers)
