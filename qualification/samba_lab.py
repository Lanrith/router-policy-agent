"""Real Samba AD fixture provisioned offline in an isolated namespace."""

import json
import logging
import os
import secrets
import subprocess

from provider_changes import CHANGES, MONITOR, VIEW, policy
from provider_driver import fixtures, routed
from providers import ROOT, certificates, check, verify, wait_for


def enroll(db, name, index):
    db.modify_ldif(f"""dn: CN={name},OU=Devices,{db.domain_dn()}
changetype: modify
add: employeeType
employeeType: mab
-
add: telephoneNumber
telephoneNumber: 02:00:00:00:00:0{index}
""")


def populate(db, password):
    base = str(db.domain_dn())
    for ou in ("Devices", "Policies"):
        db.create_ou(f"OU={ou},{base}")
    db.newuser("human", password(), userou="OU=Devices")
    for name, index in [("device", 2), ("backup", 3)]:
        db.newuser(name, password(), userou="OU=Devices")
        enroll(db, name, index)
    for name in ("cameras", "spare", "nested"):
        db.newgroup(
            name,
            groupou="OU=Policies",
            description=policy(MONITOR if name == "spare" else VIEW),
        )
    db.add_remove_group_members("cameras", ["device", "human"])
    db.add_remove_group_members("nested", ["cameras"])
    db.add_remove_group_members("spare", ["backup"])


def edit(db, step):
    # These lookups use sAMAccountName even after the RDN changes.
    if step in ("add", "remove", "restore"):
        db.add_remove_group_members(
            "cameras", ["device"], add_members_operation=step != "remove"
        )
    elif step == "rename":
        base = str(db.domain_dn())
        db.transaction_start()
        try:
            for name, ou in [("device", "Devices"), ("cameras", "Policies")]:
                db.rename(
                    f"CN={name},OU={ou},{base}", f"CN=renamed-{name},OU={ou},{base}"
                )
        except Exception:
            db.transaction_cancel()
            raise
        db.transaction_commit()
    elif step in ("disable", "enable"):
        update = db.disable_account if step == "disable" else db.enable_account
        update("(sAMAccountName=device)")
    elif step in CHANGES:
        document = CHANGES[step]
        action = (
            "delete: description"
            if document is None
            else f"replace: description\ndescription: {document}"
        )
        db.modify_ldif(
            f"dn: CN=renamed-cameras,OU=Policies,{db.domain_dn()}\nchangetype: modify\n{action}\n"
        )
    elif step == "duplicate":
        enroll(db, "human", 2)
    elif step == "unique":
        db.modify_ldif(
            f"dn: CN=human,OU=Devices,{db.domain_dn()}\nchangetype: modify\ndelete: employeeType\n-\ndelete: telephoneNumber\n"
        )
    elif step == "recreate_user":
        db.deleteuser("device")
        db.newuser("device", "LaB-0!" + secrets.token_hex(24), userou="OU=Devices")
        enroll(db, "device", 2)
        db.rename(
            f"CN=device,OU=Devices,{db.domain_dn()}",
            f"CN=renamed-device,OU=Devices,{db.domain_dn()}",
        )
    elif step == "delete":
        db.deletegroup("cameras")
    elif step == "recreate_group":
        db.newgroup("cameras", groupou="OU=Policies", description=policy(VIEW))
        db.rename(
            f"CN=cameras,OU=Policies,{db.domain_dn()}",
            f"CN=renamed-cameras,OU=Policies,{db.domain_dn()}",
        )
    elif step == "empty_scope":
        for group in ("nested", "spare", "cameras"):
            db.deletegroup(group)
    else:
        raise ValueError("Unknown fixture action")


def repeated_cookie(path, config, reader):
    # Samba 4.25 holds a cursor server-side and reissues the same nonempty
    # cookie on long searches. The spec requires refusing that profile.
    probe = subprocess.run(
        [
            "ldapsearch",
            "-H",
            "ldaps://127.0.0.1:636",
            "-x",
            "-D",
            config["bind_dn"],
            "-y",
            path / "bind",
            "-E",
            "!pr=1/noprompt",
            "-b",
            config["mapping"]["groups"]["dn"],
            "(objectClass=group)",
            "objectGUID",
        ],
        env=os.environ
        | {"LDAPTLS_REQCERT": "demand", "LDAPTLS_CACERT": str(path / "ca.pem")},
        capture_output=True,
        timeout=5,
        text=True,
        check=True,
    )
    cookies = [
        row.partition("cookie=")[-1]
        for row in probe.stdout.splitlines()
        if "cookie=" in row and not row.endswith("cookie=")
    ]
    verify(
        len(cookies) >= 2 and probe.stdout.count("objectGUID::") == 3,
        "Independent LDAP continuation probe",
    )
    if len(set(cookies)) < len(cookies):
        reason = check(path, config | {"page_size": 1}, None, reader=reader)
        verify(reason == "directory_incomplete", "Repeated cookie accepted")
        print(
            json.dumps({"page_size": 1, "rejected": reason, "repeated_cookie": True}),
            flush=True,
        )
    else:
        check(path, config | {"page_size": 1}, (2, 3, 0), reader=reader)


def verify_profile(path, config, reader):
    digest = None
    for transport, port in [("ldaps", 636), ("start_tls", 389)]:
        cfg = {**config, "transport": transport, "endpoint": f"127.0.0.1:{port}"}
        for page in (0, 2, 500):
            data = check(
                path, {**cfg, "page_size": page}, (2, 3, 0), reader=reader, details=True
            )
            verify(
                data["active_devices"] == 2
                and data["policy_groups"] == 3
                and data["direct_policy_memberships"] == 2,
                "Device enrollment or direct AD membership",
            )
            if digest is None:
                digest = data["content_sha256"]
            verify(
                data["content_sha256"] == digest and data["revision"] > 0,
                "AD paging changed the normalized records",
            )
            print(
                json.dumps(
                    {
                        "transport": transport,
                        "page_size": page,
                        "directory_server": "samba_ad",
                        "reader_profile": config["provider"],
                        "complete": True,
                    }
                ),
                flush=True,
            )
        check(
            path, {**cfg, "server_name": "incorrect.example.test"}, None, reader=reader
        )
    return digest


def verify_interoperability(path, config, reader):
    # This exercises the Microsoft profile against a second implementation
    # of the AD protocol. A Microsoft AD run remains a separate release gate.
    example = json.loads((ROOT / "examples/ldap/microsoft_ad.json").read_text())
    for name in ("id", "active", "members", "backlinks"):
        verify(
            example["mapping"][name] == config["mapping"][name], "AD schema mismatch"
        )
    profile = config | {"issuer": example["issuer"], "provider": example["provider"]}
    expected = verify_profile(path, config, reader)
    observed = verify_profile(path, profile, reader)
    verify(observed == expected, "AD profiles disagree about direct membership")
    print(
        json.dumps(
            {
                "test": "T03",
                "directory_server": "samba_ad",
                "reader_profile": "microsoft_ad",
                "interoperability_only": True,
                "microsoft_ad_tested": False,
            }
        ),
        flush=True,
    )


def run_samba(path, options):
    from samba.auth import system_session
    from samba.provision import provision

    if options.base:
        fixtures(path, options)
    binary = options.binaries / "router-policy-reader"
    hostname = "dc.example.test"
    certificates(path, hostname)

    def password():
        return "LaB-0!" + secrets.token_hex(24)

    reader = password()
    (path / "bind").write_text(reader)
    (path / "bind").chmod(0o600)
    target = path / "dc"
    result = provision(
        logging.getLogger("lab"),
        system_session(),
        targetdir=str(target),
        realm="EXAMPLE.TEST",
        hostname="dc",
        hostip="127.0.0.1",
        domain="EXAMPLE",
        adminpass=password(),
        serverrole="active directory domain controller",
        dns_backend="NONE",
        use_rfc2307=True,
    )
    conf = target / "etc/smb.conf"
    conf.write_text(
        conf.read_text().replace(
            "[global]",
            f"""[global]
    interfaces = lo
    bind interfaces only = yes
    server services = ldap
    log file = {path}/server.log
    pid directory = {path}
    tls enabled = yes
    tls cafile = {path}/ca.pem
    tls keyfile = {path}/server.key
    tls certfile = {path}/server.pem
""",
        )
    )
    db = result.samdb
    populate(db, password)
    db.newuser("policy-reader", reader)
    config = json.loads((ROOT / "examples/ldap/samba_ad.json").read_text())
    config.update(
        server_name=hostname,
        endpoint="127.0.0.1:636",
        replica_lag_ms=0,
        page_size=2,
        timeout_ms=4800,
    )
    with (path / "server-output").open("w") as output:
        daemon = subprocess.Popen(
            ["samba", "-i", "-M", "single", "-s", conf],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=output,
        )
        try:
            wait_for(daemon, 636)
            import socket
            import ssl

            context = ssl.create_default_context(cafile=str(path / "ca.pem"))
            with (
                socket.create_connection(("127.0.0.1", 636), timeout=4) as conn,
                context.wrap_socket(conn, server_hostname=hostname) as peer,
            ):
                print("Samba test TLS", peer.version())
            repeated_cookie(path, config, binary)
            verify_interoperability(path, config, binary)
            new = password()
            (path / "bind").write_text(new)
            verify(
                check(path, config, None, reader=binary) == "directory_bind",
                "Uninstalled credential accepted",
            )
            db.setpassword("(sAMAccountName=policy-reader)", new)
            check(path, config, (2, 3, 0), reader=binary)
            print("T03 Samba AD checks passed", flush=True)
            if options.base:
                edit(db, "remove")
                routed(path, options, lambda step: edit(db, step))
            print(
                json.dumps(
                    {
                        "result": "pass",
                        "provider": "samba_ad",
                        "production_approved": False,
                    }
                )
            )
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
