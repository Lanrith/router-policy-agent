"""Local T03 provider fixtures. All base DNs, passwords and CAs are disposable."""

import argparse
import hashlib
import json
import os
import secrets
import socket
import subprocess
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / "target/release/router-policy-reader"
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


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, text=True, stdout=subprocess.PIPE, **kwargs
    ).stdout


def verify(condition, reason):
    if not condition:
        raise AssertionError(reason)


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


def mapping():
    config = json.loads((ROOT / "examples/ldap/authentik.json").read_text())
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


def check(path, config, expected, ca="ca.pem", *, details=False, reader=None):
    settings = path / "reader.json"
    settings.write_text(json.dumps(config))
    result = subprocess.run(
        [
            reader or READER,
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
        verify(
            marker not in result.stdout + result.stderr,
            "Private directory data in output",
        )
    if expected is None:
        verify(
            result.returncode != 0 and not result.stdout,
            "Incomplete or untrusted read accepted",
        )
        return json.loads(result.stderr)["reason"]
    verify(result.returncode == 0, ("Reader check failed", result.stderr[:120]))
    data = json.loads(result.stdout)
    verify(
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
        service = subprocess.Popen(
            ["slapd", "-f", conf, "-h", listen, "-d", "0"], stderr=log, stdout=log
        )
        try:
            wait_for(service, 1636)
            ldap(path, "ldapadd", tree(password))
            yield mapping()
        finally:
            service.terminate()
            service.wait(timeout=10)


def openldap_suite(path, reader):
    with reader.open("rb") as program:
        digest = hashlib.file_digest(program, "sha256").hexdigest()
    print(json.dumps({"test": "T03", "reader_sha256": digest}), flush=True)
    inspect = partial(check, reader=reader)

    with openldap(path) as config:
        for transport, port in [("ldaps", 1636), ("start_tls", 1389)]:
            cfg = {**config, "transport": transport, "endpoint": f"127.0.0.1:{port}"}
            baseline = inspect(path, cfg, (3, 3, 0), details=True)
            for page in (1, 2, 3):
                page_data = inspect(
                    path, {**cfg, "page_size": page}, (3, 3, 0), details=True
                )
                verify(
                    page_data["content_sha256"] == baseline["content_sha256"],
                    "Paging changed the normalized records",
                )
                verify(
                    page_data["authority"] != baseline["authority"],
                    "Paging profile is missing from the installation fingerprint",
                )
            inspect(path, {**cfg, "server_name": "wrong.example.test"}, None)
            inspect(path, cfg, None, "server.pem")
            inspect(
                path,
                {
                    **cfg,
                    "endpoint": f"127.0.0.1:{1636 if port == 1389 else 1389}",
                    "timeout_ms": 300,
                },
                None,
            )
        new = secret(path / "bind")
        inspect(path, config, None)
        ldap(
            path,
            "ldapmodify",
            f"dn: {USER}\nchangetype: modify\nreplace: userPassword\nuserPassword: {new}\n",
        )
        inspect(path, config, (3, 3, 0))
        ldap(
            path,
            "ldapmodify",
            f"dn: cn=g2,ou=groups,{DOMAIN}\nchangetype: modify\nadd: description\ndescription: malformed\n",
        )
        inspect(path, config, (3, 3, 1))
        ldap(path, "ldapmodify", f"dn: cn=g2,ou=groups,{DOMAIN}\nchangetype: delete\n")
        inspect(path, config, (3, 2, 0))
        for group in (3, 4):
            ldap(
                path,
                "ldapmodify",
                f"dn: cn=g{group},ou=groups,{DOMAIN}\nchangetype: delete\n",
            )
        inspect(path, config, (3, 0, 0))
        inspect(
            path,
            {
                **config,
                "mapping": {
                    **config["mapping"],
                    "groups": {
                        **config["mapping"]["groups"],
                        "dn": "ou=missing," + DOMAIN,
                    },
                },
            },
            None,
        )
        print(
            "T03 OpenLDAP transport, paging, rotation, deletion and missing-scope checks passed"
        )
        print(
            json.dumps(
                {"provider": "openldap", "result": "pass", "production_approved": False}
            ),
            flush=True,
        )


def main():
    from provider_driver import add_router_options, isolate

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["openldap", "samba"])
    add_router_options(parser)
    args = parser.parse_args()
    if bool(args.base) != bool(args.base_sha256) or (
        args.base and args.suite != "samba"
    ):
        parser.error("Pass --base and --base-sha256 together with samba")
    if os.environ.get("POLICY_ISOLATED_TEST") != "yes":
        isolate(args.suite)
    os.umask(0o077)
    verify(
        os.getpid() == 1
        and os.geteuid() == 0
        and Path("/proc/self/uid_map").read_text().split()[1] != "0"
        and os.readlink("/proc/self/ns/net") != os.environ.get("POLICY_OUTER_NETWORK")
        and socket.if_nameindex() == [(1, "lo")],
        "A disposable network namespace with loopback only is required",
    )
    with TemporaryDirectory(prefix="policy-directory-") as tmp:
        if args.suite == "openldap":
            openldap_suite(Path(tmp), args.binaries / "router-policy-reader")
        else:
            from samba_lab import run_samba

            run_samba(Path(tmp), args)


if __name__ == "__main__":
    from diagnostics import checked_main

    checked_main(main)
