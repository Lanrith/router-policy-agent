"""Real Samba AD fixture provisioned offline in an isolated namespace."""

import json
import logging
import secrets
import subprocess

from providers import ROOT, RULE, certificates, check, wait_for


def run_samba(path):
    from samba.auth import system_session
    from samba.provision import provision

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
    base = str(db.domain_dn())
    for ou in ("Devices", "Policies"):
        db.create_ou(f"OU={ou},{base}")
    db.newuser("policy-reader", reader)
    db.newuser("device", password(), userou="OU=Devices")
    db.newgroup(
        "cameras",
        groupou="OU=Policies",
        description=json.dumps(RULE, separators=(",", ":")),
    )
    db.add_remove_group_members("cameras", ["device"], add_members_operation=True)
    db.modify_ldif(f"""dn: CN=device,OU=Devices,{base}
changetype: modify
add: employeeType
employeeType: mab
-
add: telephoneNumber
telephoneNumber: 02:00:00:00:00:02
""")
    del db, result
    config = json.loads((ROOT / "examples/ldap/samba_ad.json").read_text())
    config.update(
        bind_dn=f"CN=policy-reader,CN=Users,{base}",
        server_name=hostname,
        endpoint="127.0.0.1:636",
        replica_lag_ms=0,
    )
    fields = config["mapping"]
    fields.update(
        enrollment=dict(name="employeeType", value="mab"),
        mac="telephoneNumber",
        key="telephoneNumber",
        policy="description",
    )
    fields["devices"]["dn"] = f"OU=Devices,{base}"
    fields["groups"]["dn"] = f"OU=Policies,{base}"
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
            with socket.create_connection(("127.0.0.1", 636), timeout=4) as conn:
                with context.wrap_socket(conn, server_hostname=hostname) as peer:
                    print("Samba test TLS", peer.version())
            for transport, port in [("ldaps", 636), ("start_tls", 389)]:
                cfg = {
                    **config,
                    "transport": transport,
                    "endpoint": f"127.0.0.1:{port}",
                }
                print(transport)
                for page in (0, 1, 500):
                    check(path, {**cfg, "page_size": page}, (1, 1, 0))
                check(path, {**cfg, "server_name": "incorrect.example.test"}, None)
            print("T03 Samba AD checks passed")
        except Exception:
            for log in (path / "server-output", path / "server.log"):
                if log.is_file():
                    for line in log.read_text(errors="replace").splitlines()[-12:]:
                        if all(
                            word not in line.lower()
                            for word in ("password", "secret", "credential")
                        ):
                            print(line[:170])
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
