"""Exercise the generated proxy and packaged upstream using synthetic clients."""

import fcntl
import grp
import json
import os
import re
import shutil
import socket
import threading
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

RADIUS = Path("/etc/freeradius/3.0")
PROXY = Path("/run/proxy")
UPSTREAM = Path("/run/upstream")
JOURNAL = Path("/run/lanrith-radius")
WIRED = "192.168.10.40"
WIFI = "192.168.10.49"
DAEMON = "/usr/sbin/freeradius"
MODULE = "/usr/lib/lanrith/radius-admission"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def prepare():
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "Guest suite only",
    )
    require(os.listdir("/sys/class/net") == ["lo"], "Private loopback network required")
    for name in ["freeradius", "lanrith-radius"]:
        Path("/run/" + name).mkdir(exist_ok=True)
    log = Path("/var/log/freeradius")
    log.mkdir(parents=True, exist_ok=True)
    for directory in [log, Path("/run/freeradius")]:
        shutil.chown(directory, "freerad", "freerad")
    if "lanrith-records:" not in Path("/etc/group").read_text():
        with Path("/etc/group").open("a") as groups:
            groups.write("lanrith-records:x:748:\n")
    if "lanrith-evidence" not in Path("/etc/group").read_text():
        with Path("/etc/group").open("a") as groups:
            groups.write("lanrith-evidence:x:747:freerad\n")
    for name in ["usr/lib/lanrith", "usr/share/lanrith"]:
        shutil.copytree("/work/" + name, "/" + name, dirs_exist_ok=True)
    Path(MODULE).chmod(0o755)
    policy = json.loads(Path("/usr/share/lanrith/radius.json").read_bytes())
    for host in [*policy["listeners"], WIRED, WIFI, policy["proxy"]["address"]]:
        subprocess.run(
            [
                "ip",
                "addr",
                "add",
                host + ("/128" if ":" in host else "/32"),
                "dev",
                "lo",
            ],
            check=True,
        )
    for root in [PROXY, UPSTREAM]:
        if root.exists():
            shutil.rmtree(root)
        shutil.copytree(RADIUS, root, symlinks=True)
        settings = root / "radiusd.conf"
        settings.write_text(
            settings.read_text().replace(
                "raddbdir = /etc/freeradius/3.0", "raddbdir = " + str(root)
            )
        )
        for name in ["sites-enabled/inner-tunnel", "mods-enabled/eap"]:
            (root / name).write_text("# test\n")
    for path in Path("/work/etc/freeradius/3.0").rglob("*"):
        if path.is_file():
            destination = PROXY / path.relative_to("/work/etc/freeradius/3.0")
            destination.write_bytes(path.read_bytes())
    for root in [PROXY, UPSTREAM]:
        for path in [root, *root.rglob("*")]:
            if not path.is_symlink():
                os.chown(path, 0, grp.getgrnam("freerad").gr_gid)
    configure_upstream(policy)
    subprocess.run([MODULE, "bootstrap"], check=True)
    return policy


def configure_upstream(policy):
    (UPSTREAM / "clients.conf").write_text(
        "client edge {\n ipaddr = "
        + policy["proxy"]["source"]
        + '\n secret = "'
        + "C" * 32
        + '"\n require_message_authenticator = yes\n}\n'
    )
    (UPSTREAM / "proxy.conf").write_text("proxy server {\n default_fallback = no\n}\n")
    (UPSTREAM / "sites-enabled/default").write_text(
        """server default {
    listen {
        type = auth
        ipaddr = """
        + policy["proxy"]["address"]
        + """
        port = 1812
    }
    authorize {
        if (&User-Name == "02ABCDEF0002") {
            update reply {
                Reply-Message := "TEST-REJECT"
                Tunnel-Type := VLAN
                Tunnel-Medium-Type := IEEE-802
                Tunnel-Private-Group-Id := "1"
            }
            reject
        }
        if (&User-Name == "02ABCDEF0003") {
            update control {
                Response-Packet-Type := Access-Challenge
            }
            handled
        }
        update control {
            Cleartext-Password := &User-Name
        }
        pap
    }
    authenticate {
        Auth-Type PAP {
            pap
        }
    }
    post-auth {
        update reply {
            Reply-Message := "TEST-EXTRA"
        }
        if (&User-Name == "02ABCDEF0009") {
            update reply {
                Session-Timeout := 1
            }
        }
        if (&User-Name != "02ABCDEF0004") {
            update reply {
                Tunnel-Type := VLAN
                Tunnel-Medium-Type := IEEE-802
            }
            if (&User-Name == "02ABCDEF0005") {
                update reply {
                    Tunnel-Private-Group-Id := "1"
                }
            }
            elsif (&User-Name == "02ABCDEF0006") {
                update reply {
                    Tunnel-Private-Group-Id := "98"
                }
            }
            elsif (&User-Name != "02ABCDEF0007") {
                update reply {
                    Tunnel-Private-Group-Id := "22"
                }
            }
        }
    }
}
"""
    )


@contextmanager
def daemon(root):
    log = root.with_suffix(".log")
    with log.open("w") as stream:
        process = subprocess.Popen(
            [DAEMON, "-f", "-xx", "-lstdout", "-d", str(root)],
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
        try:
            start = time.monotonic()
            while "Ready to process requests" not in log.read_text():
                if process.poll() is not None or time.monotonic() - start > 16:
                    errors = [
                        line
                        for line in log.read_text().splitlines()
                        if any(
                            word in line.lower()
                            for word in (
                                "error",
                                "invalid",
                                "failed",
                                "unable",
                                "expected",
                                "unknown",
                                "parse",
                                "cannot",
                            )
                        )
                    ]
                    raise RuntimeError((root.name, errors[-8:]))
                time.sleep(0.03)
            yield
        except Exception:
            for entry in log.read_text().splitlines()[-160:]:
                if any(
                    word in entry.lower()
                    for word in (
                        "failed",
                        "error",
                        "timed out",
                        "timeout",
                        "access-reject",
                        "unexpected",
                        "lanrith_decide:",
                        "lanrith_receipt:",
                        "accounting-response",
                        "invalid",
                        "could not",
                        "permission denied",
                    )
                ):
                    if (
                        "password" not in entry.lower()
                        and "secret" not in entry.lower()
                    ):
                        safe = re.sub(r"(?i)[a-f0-9]{32,}", "[redacted]", entry)
                        print(root.name, safe[:240], flush=True)
            raise
        finally:
            process.terminate()
            process.wait(timeout=10)


def send(policy, packet, kind="auth", wifi=False):
    address = policy["listeners"][0] + (":1812" if kind == "auth" else ":1813")
    source = WIFI if wifi else WIRED
    start = time.monotonic()
    result = subprocess.run(
        [
            "/usr/bin/radclient",
            "-x",
            "-r",
            "1",
            "-t",
            "5",
            address,
            kind,
            ("B" if wifi else "A") * 32,
        ],
        capture_output=True,
        text=True,
        input=packet
        + "Message-Authenticator = 0x00\nPacket-Src-IP-Address = "
        + source
        + "\n",
        timeout=8,
    )
    elapsed = time.monotonic() - start
    response = [part for part in result.stdout.splitlines() if "Received " in part]
    require(
        len(response) == 1,
        (
            kind,
            "missing or duplicate NAS response",
            result.returncode,
            len(response),
            len(result.stdout),
            [
                part.split(" ", 1)[0][:12]
                for part in result.stdout.splitlines()
                if not part.startswith((" ", "\t"))
            ][:16],
            [
                line[:96]
                for line in result.stdout.splitlines()
                if "ERROR" in line or "Received " in line or "No reply" in line
            ],
            result.stderr[-200:],
        ),
    )
    require(elapsed < policy["nas_retry_seconds"], ("exceeded retry budget", elapsed))
    return result.stdout.split("Received ", 1)[1]


def login(policy, n, port, expected, vlan=None, ssid="", extra=""):
    mac = f"02ABCDEF{n:04d}"
    fields = (
        f'User-Name = "{mac}"\nUser-Password = "{mac}"\nCalling-Station-Id = "{mac}"\n'
    )
    if port is not None:
        fields += f"NAS-Port = {port}\n"
    if ssid:
        fields += f'Called-Station-Id = "02-00-00-00-00-01:{ssid}"\n'
    output = send(policy, fields + extra, wifi=bool(ssid))
    require(
        output.startswith("Access-" + expected),
        (n, port, ssid, expected, output.splitlines()[0]),
    )
    require("TEST-" not in output, "upstream attribute escaped filtering")
    if vlan is None:
        require("Tunnel-" not in output, (n, port, "unexpected override"))
    else:
        require(
            f'Tunnel-Private-Group-Id:0 = "{vlan}"' in output
            and output.count("Tunnel-") == 3,
            (n, port, "missing or duplicate VLAN"),
        )
    if expected == "Accept":
        require("Class = " in output, (n, port, "missing correlation token"))
    return output


def journal():
    cursor, length = map(int, (JOURNAL / "progress").read_text().split())
    data = (JOURNAL / "events").read_bytes()
    require(len(data) == length, "receipt size mismatch")
    records = [json.loads(line) for line in data.splitlines()]
    require(
        len(records) == cursor
        and [item["cursor"] for item in records] == list(range(1, cursor + 1)),
        "receipt cursor mismatch",
    )
    return records


def account(policy, accepted):
    token = re.search(r"Class = (.+)", accepted).group(1).strip()
    for kind, seconds in [("Start", 0), ("Interim-Update", 1), ("Stop", 2)]:
        sent = int(time.time())
        fields = (
            f'Class = {token}\nNAS-Port = 5\nCalling-Station-Id = "02-AB-CD-EF-00-01"\n'
            f'Acct-Status-Type = {kind}\nAcct-Session-Id = "session-1"\nAcct-Session-Time = {seconds}\n'
            f"Event-Timestamp = {sent}\nAcct-Delay-Time = 0\n"
            "Framed-IP-Address = 192.168.22.42\nFramed-IPv6-Address = fd20::42\n"
        )
        if kind == "Stop":
            # Only the two session references and authenticated NAS matter.
            # Even duplicated optional observations cannot hide a valid Stop.
            fields += "Event-Timestamp = 1\nAcct-Delay-Time = 86401\n"
        reply = send(policy, fields, kind="acct")
        require(reply.startswith("Accounting-Response"), "accounting blocked")
        record = journal()[-1]
        event = ["start", "interim", "stop"][seconds]
        require(event in record["event"], ("missing accounting", event))
        report = record["event"][event]
        require(
            report["admission_id"] == journal()[0]["event"]["admission"]["id"],
            "wrong admission",
        )
        if kind != "Stop":
            require(
                report["addresses"] == ["192.168.22.42", "fd20::42"]
                and "vlan" not in report,
                "assumed placement",
            )
            require(report["event_s"] == sent, "accounting timestamp")
        time.sleep(1.02)


def proof(incarnation):
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    Path("/run/lanrith-radius-ports.json").write_text(
        json.dumps(
            {
                "fixed": {
                    "network": "devices",
                    "incarnation": incarnation,
                    "valid_until_ms": now + 120_000,
                }
            }
        )
    )


@contextmanager
def invalid_response(policy):
    # A local dummy provider returns a truncated response to its only
    # transaction. It must never qualify as evidence of a timeout.
    require(os.listdir("/sys/class/net") == ["lo"], "not isolated")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.settimeout(6)
        server.bind((policy["proxy"]["address"], 1812))
        seen = []

        def respond():
            data, peer = server.recvfrom(4096)
            seen.append(len(data))
            server.sendto(b"\x02", peer)

        worker = threading.Thread(target=respond, daemon=True)
        worker.start()
        yield
        worker.join(7)
        require(len(seen) == 1, "missing upstream transaction")


@contextmanager
def reply_observer():
    # PID 1 in the test guest takes the place of socket activation.
    # Use the actual generated rules and exactly the service's read command.
    subprocess.run(["nft", "-f", "/work/counter.nft"], check=True)
    unit = Path("/work/usr/lib/systemd/system/lanrith-radius-replies@.service")
    command = next(
        line.split("=", 1)[1]
        for line in unit.read_text().splitlines()
        if line.startswith("ExecStart=")
    )
    require(
        command == "/usr/sbin/nft -j -a list counter inet lanrith radius_upstream_seen",
        "unexpected observer",
    )
    path = Path("/run/lanrith-radius-replies.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        shutil.chown(path, "root", "freerad")
        path.chmod(0o660)
        listener.listen(8)
        listener.settimeout(0.2)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                with client:
                    subprocess.run(command.split(), stdout=client, check=True)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield
        finally:
            stop.set()
            worker.join(2)
            path.unlink()


def main():
    policy = prepare()
    proof("port-a")
    with reply_observer(), daemon(PROXY):
        with daemon(UPSTREAM):
            success = login(policy, 1, 5, "Accept", 22)
            account(policy, success)
            login(policy, 8, 5, "Accept", 22)
            limited = login(policy, 9, 5, "Accept", 22)
            require("Session-Timeout = 1" in limited, "missing session limit")
            require(
                journal()[-1]["event"]["admission"]["session_limit_s"] == 1,
                "missing session limit receipt",
            )
            login(policy, 1, 6, "Accept")
            login(policy, 2, 5, "Reject")
            login(policy, 2, 6, "Accept")
            login(policy, 5, 6, "Reject")
            login(policy, 4, 5, "Reject")
            login(policy, 4, 6, "Accept")
            login(policy, 6, 5, "Reject")
            login(policy, 7, 6, "Reject")
            login(policy, 3, 6, "Reject")
            login(policy, 5, None, "Accept", ssid="Camera")
            login(policy, 2, None, "Accept", 22, ssid="Guest")
            login(policy, 2, None, "Reject", ssid="Camera")
            prior = len(journal())
            login(policy, 1, None, "Reject")
            login(policy, 1, 5, "Reject", extra="NAS-Port = 6\n")
            require(len(journal()) == prior, "ambiguous requests reached the provider")
            require(
                any(
                    record["event"].get("admission", {}).get("source")
                    == "local_default"
                    for record in journal()
                ),
                "missing local receipt",
            )
        with invalid_response(policy):
            login(policy, 8, 5, "Reject")
            require(
                journal()[-1]["event"]["admission"]["upstream"] == "invalid",
                "timeout confusion",
            )
        login(policy, 8, 5, "Reject")
        login(policy, 9, 5, "Reject")
        before = json.loads((JOURNAL / "cache").read_bytes())
        login(policy, 1, 5, "Accept", 22)
        require(
            before == json.loads((JOURNAL / "cache").read_bytes()), "hit extended cache"
        )
        require(
            journal()[-1]["event"]["admission"]["source"] == "outage_cache",
            "missing outage receipt",
        )
        login(policy, 1, 6, "Accept")
        proof("port-b")
        login(policy, 1, 6, "Reject")
        login(policy, 2, 6, "Reject")
        with daemon(UPSTREAM):
            login(policy, 1, 6, "Accept")
            login(policy, 1, 5, "Accept", 22)
        Path("/run/lanrith-radius-ports.json").unlink()
        login(policy, 1, 6, "Reject")
        proof("port-b")
        login(policy, 1, 6, "Reject")
        with daemon(UPSTREAM):
            with (JOURNAL / "cache").open("rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                login(policy, 2, 5, "Reject")
                login(policy, 1, 5, "Accept", 22)
            require(
                not (JOURNAL / "cache-ready").stat().st_size, "cache loss not latched"
            )
            cursor = len(journal())
            with (JOURNAL / "progress").open("rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                login(policy, 1, 5, "Accept", 22)
                response = send(
                    policy, "Acct-Status-Type = Accounting-On\n", kind="acct"
                )
                require(
                    response.startswith("Accounting-Response"), "accounting blocked"
                )
            require(not (JOURNAL / "ready").stat().st_size, "receipt loss not latched")
            require(len(journal()) == cursor, "writer skipped the lock")
        login(policy, 1, 5, "Reject")
    print("T12 generated scope checks passed", flush=True)


if __name__ == "__main__":
    main()
