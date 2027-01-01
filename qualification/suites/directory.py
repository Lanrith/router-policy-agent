"""T03 real OpenLDAP changes through the reader, reconciler and forwarding path."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from . import kernel as k
from . import service
from .network import isolated, probe, require, run, topology

CREDENTIALS = Path("/run/credentials/router-policy-reader.service")
ROOT = Path(__file__).resolve().parents[2]
DOMAIN = "dc=example,dc=test"
MANAGER = "cn=fixture," + DOMAIN
USER = "cn=reader," + DOMAIN
HOST = "directory0.example.test"
RULE = {
    "schema_version": 3,
    "rules": [
        {
            "id": "monitor",
            "direction": "from_device",
            "peer": {"network": "lan1"},
            "protocol": "udp",
            "ports": [9000],
            "reason": "synthetic monitoring",
        }
    ],
}


def certificates(path, hostname=HOST):
    opts = {"cwd": path, "stderr": subprocess.DEVNULL}
    run(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:true",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-subj",
        "/CN=policy-lab",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        **opts,
    )
    run(
        "openssl",
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-subj",
        f"/CN={hostname}",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
        **opts,
    )
    (path / "certificate.conf").write_text(
        "subjectAltName=DNS:"
        + hostname
        + ",IP:127.0.0.1"
        + "\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nauthorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n"
    )
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-days",
        "1",
        "-CAcreateserial",
        "-out",
        "server.pem",
        "-extfile",
        "certificate.conf",
        **opts,
    )


def secret(path):
    value = secrets.token_hex(24)
    path.write_text(value)
    path.chmod(0o600)
    return value


def wait_for(process, port):
    limit = time.monotonic() + 18
    while process.poll() is None and time.monotonic() < limit:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("Directory fixture failed to start")


def mapping(root):
    config = json.loads((root / "examples/ldap/authentik.json").read_text())
    config.update(
        bind_dn=USER, transport="ldaps", endpoint="127.0.0.1:1636", replica_lag_ms=0
    )
    config["mapping"].update(
        id="entryUUID",
        enrollment={"name": "employeeType", "value": "mab"},
        key="telephoneNumber",
        mac="telephoneNumber",
        active="description",
        policy="description",
    )
    config["mapping"]["devices"]["class"] = "inetOrgPerson"
    config["mapping"]["groups"]["class"] = "groupOfNames"
    config["mapping"].pop("backlinks")
    return config


def check(path, config, expected, ca="ca.pem", *, details=False, reader):
    settings = path / "reader.json"
    settings.write_text(json.dumps(config))
    result = subprocess.run(
        [
            reader,
            "check",
            settings,
            "--ca",
            path / ca,
            "--password-file",
            path / "bind",
        ],
        check=False,
        capture_output=True,
        timeout=20,
        text=True,
    )
    for marker in [
        (path / "bind").read_text(),
        "cn=reader",
        "02:00:00",
        "synthetic monitoring",
    ]:
        require(
            marker not in result.stdout + result.stderr,
            "Private directory data in output",
        )
    if expected is None:
        require(
            result.returncode != 0 and not result.stdout,
            "Incomplete or untrusted read accepted",
        )
        return json.loads(result.stderr)["reason"]
    require(result.returncode == 0, ("Reader check failed", result.stderr[:120]))
    data = json.loads(result.stdout)
    require(
        data.get("complete")
        and tuple(data[k] for k in ("devices", "groups", "invalid_groups")) == expected,
        ("Unexpected snapshot summary", data),
    )
    return data if details else data["authority"]


def ldap(path, operation, text):
    env = {
        **os.environ,
        "LDAPTLS_CACERT": str(path / "ca.pem"),
        "LDAPTLS_REQCERT": "demand",
    }
    # Management uses only the private local UNIX socket.
    uri = "ldapi://" + str(path / "ldap.sock").replace("/", "%2F")
    return run(
        operation,
        "-x",
        "-H",
        uri,
        "-D",
        MANAGER,
        "-y",
        path / "admin",
        input=text,
        env=env,
    )


def tree(password):
    entries = [
        f"dn: {DOMAIN}\nobjectClass: domain\ndc: example",
        f"dn: {USER}\nobjectClass: simpleSecurityObject\nobjectClass: organizationalRole\ncn: reader\nuserPassword: {password}",
    ]
    for group in ["users", "groups"]:
        entries.append(
            f"dn: ou={group},{DOMAIN}\nobjectClass: organizationalUnit\nou: {group}"
        )
    for number in range(2, 5):
        entries.append(f"""dn: uid=device{number},ou=users,{DOMAIN}
objectClass: inetOrgPerson
cn: device{number}
sn: camera
uid: device{number}
description: TRUE
employeeType: mab
telephoneNumber: 02:00:00:00:00:{number:02x}""")
        entries.append(f"""dn: cn=g{number},ou=groups,{DOMAIN}
objectClass: groupOfNames
cn: g{number}
member: uid=device{number},ou=users,{DOMAIN}
description: {json.dumps(RULE, separators=(",", ":"))}""")
    return "\n\n".join(entries) + "\n"


@contextmanager
def openldap(path, runtime=None):
    certificates(path)
    password = secret(path / "bind")
    admin = secret(path / "admin")
    schema = runtime / "schema" if runtime else Path("/etc/openldap/schema")
    module = ""
    if runtime and (runtime / "lib/back_mdb.so").exists():
        module = f"moduleload {runtime}/lib/back_mdb.so\n"
    if not schema.is_dir():
        schema = Path("/etc/ldap/schema")
    conf = path / "slapd.conf"
    conf.write_text(f'''include {schema}/core.schema
include {schema}/cosine.schema
include {schema}/inetorgperson.schema
pidfile {path}/slapd.pid
argsfile {path}/slapd.args
TLSCACertificateFile {path}/ca.pem
TLSCertificateFile {path}/server.pem
TLSCertificateKeyFile {path}/server.key
{module}database mdb
maxsize 16777216
directory {path}
suffix "{DOMAIN}"
rootdn "{MANAGER}"
rootpw {admin}
access to attrs=userPassword by self write by anonymous auth by * none
access to * by dn.exact="{USER}" read by * none
''')
    conf.chmod(0o600)
    listen = "ldap://127.0.0.1:1389 ldaps://127.0.0.1:1636 ldapi://" + str(
        path / "ldap.sock"
    ).replace("/", "%2F")
    with (path / "slapd.log").open("w") as log:
        slapd = subprocess.Popen(
            ["slapd", "-f", conf, "-h", listen, "-d", "0"], stderr=log, stdout=log
        )
        try:
            wait_for(slapd, 1636)
            ldap(path, "ldapadd", tree(password))
            yield mapping(runtime or ROOT)
        finally:
            slapd.terminate()
            slapd.wait(timeout=10)


RUNTIME = Path("/work/openldap")
GROUP = f"cn=g2,ou=groups,{DOMAIN}"
OTHER = f"cn=g3,ou=groups,{DOMAIN}"
DEVICE = f"uid=device2,ou=users,{DOMAIN}"


def credential(path, name):
    CREDENTIALS.mkdir(parents=True, exist_ok=True)
    target = CREDENTIALS / name
    tmp = CREDENTIALS / "rotation"
    shutil.copyfile(path, tmp)
    tmp.chmod(0o400)
    os.chown(tmp, k.USERS["reader"], k.GROUP)
    tmp.replace(target)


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
        return lambda: ldap(
            path, "ldapmodify", f"dn: {dn}\nchangetype: modify\n{action}\n"
        )

    def replace(dn, key, value):
        return modify(dn, f"replace: {key}\n{key}: {value}")

    def delete(dn):
        return lambda: ldap(path, "ldapmodify", f"dn: {dn}\nchangetype: delete\n")

    renamed = f"cn=renamed,ou=groups,{DOMAIN}"
    with k.daemon("reader", "serve"):
        wait(peers, "initial direct membership", 2)
        first = identities()
        wait(
            peers,
            "group rename",
            2,
            lambda: ldap(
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
            replace(renamed, "description", json.dumps(RULE)),
        )
        wait(peers, "inactive identity", 0, replace(DEVICE, "description", "FALSE"))
        wait(peers, "reactivate", 2, replace(DEVICE, "description", "TRUE"))
        previous = service.health()["last_directory_ms"]
        # A failed bind must not slide the last good directory timestamp.
        password = secret(path / "bind")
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
        wait(peers, "credential rotation", 2, replace(USER, "userPassword", password))
        wait(peers, "device deletion", 0, delete(DEVICE))


@contextmanager
def fixture():
    """Expose only loopback LDAPS to the real Rust reader in this guest."""
    isolated()
    os.environ["PATH"] = str(RUNTIME / "bin") + ":" + os.environ["PATH"]
    with TemporaryDirectory(dir="/run") as tmp:
        path = Path(tmp)
        with openldap(path, RUNTIME) as config:
            config.update(timeout_ms=2800, page_size=2)
            yield path, config


def setup(site, path, config, *, interval=3000):
    site.update(
        issuer=config["issuer"],
        directory_authority=check(
            path, config, (3, 3, 0), reader=Path(k.PREFIX + "reader")
        ),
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
            with service.samples():
                exercise(path, peers)
