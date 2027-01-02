"""Exercise the generated proxy and packaged upstream using synthetic clients."""

import fcntl
import grp
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .network import measurement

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


def prepare(work=Path("/work")):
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
        shutil.copytree(work / name, "/" + name, dirs_exist_ok=True)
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
    for path in (work / "etc/freeradius/3.0").rglob("*"):
        if path.is_file():
            destination = PROXY / path.relative_to(work / "etc/freeradius/3.0")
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
        if (&User-Name == "02ABCDEF0014") {
            update reply {
                Reply-Message := "TEST-DISABLED"
            }
            reject
        }
        if (&User-Name == "02ABCDEF0015") {
            update reply {
                Reply-Message := "TEST-ACTIVE"
                Session-Timeout := 1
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
        if (&User-Name == "02ABCDEF0016") {
            update reply {
                Tunnel-Type:1 := VLAN
                Tunnel-Medium-Type:1 := IEEE-802
                Tunnel-Private-Group-Id:1 := "22"
            }
        }
        elsif (&User-Name == "02ABCDEF0017") {
            update reply {
                Tunnel-Type:31 := VLAN
                Tunnel-Medium-Type:31 := IEEE-802
                Tunnel-Private-Group-Id:31 := "22"
            }
        }
        elsif (&User-Name == "02ABCDEF0018") {
            update reply {
                Tunnel-Type:1 := VLAN
                Tunnel-Medium-Type:2 := IEEE-802
                Tunnel-Private-Group-Id:1 := "22"
            }
        }
        elsif (&User-Name == "02ABCDEF0019") {
            update reply {
                Tunnel-Type:1 := VLAN
                Tunnel-Medium-Type:1 := IEEE-802
                Tunnel-Private-Group-Id:1 := "22"
                Tunnel-Type:2 += VLAN
            }
        }
        elsif (&User-Name == "02ABCDEF0020") {
            update reply {
                Tunnel-Type:1 := VLAN
                Tunnel-Medium-Type:1 := IEEE-802
                Tunnel-Private-Group-Id:1 := "22"
                Tunnel-Type:31 += VLAN
                Tunnel-Medium-Type:31 += IEEE-802
                Tunnel-Private-Group-Id:31 += "22"
            }
        }
        elsif (&User-Name != "02ABCDEF0004") {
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
            elsif (&User-Name == "02ABCDEF0010") {
                update reply {
                    Tunnel-Private-Group-Id := "4095"
                }
            }
            elsif (&User-Name == "02ABCDEF0011") {
                update reply {
                    Tunnel-Private-Group-Id := "22"
                    Tunnel-Private-Group-Id += "1"
                }
            }
            elsif (&User-Name == "02ABCDEF0012") {
                update reply {
                    Tunnel-Private-Group-Id := "22"
                    Tunnel-Type += VLAN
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


def failure_counts(log):
    """Keep messages, authentication fields and packet contents out of CI."""
    categories = (
        "invalid",
        "error",
        "failed",
        "timeout",
        "permission denied",
        "unknown",
        "cannot",
        "parse",
        "timed out",
        "could not",
        "unexpected",
    )
    with log.open("rb") as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - 16_384))
        tail = stream.read(16_384).lower()
    return {
        label: count for label in categories if (count := tail.count(label.encode()))
    }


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
                    raise RuntimeError((root.name, "server startup failed"))
                time.sleep(0.03)
            yield
        except Exception:
            print(
                json.dumps({"service": root.name, "failures": failure_counts(log)}),
                flush=True,
            )
            raise
        finally:
            process.terminate()
            process.wait(timeout=10)


class Exchange:
    """Capture only timing, response type and counts on the synthetic NAS leg."""

    def __init__(self, policy, kind, source):
        self.source = source
        self.target = (policy["listeners"][0], 1812 if kind == "auth" else 1813)
        self.budget = policy["nas_retry_seconds"]
        self.kind = kind

    def relay(self, channel, duplicate):
        channel.settimeout(self.budget)
        request, client = channel.recvfrom(4096)
        require(
            client[0] == self.source and len(request) >= 20, "missing fixture request"
        )
        start = time.monotonic_ns()
        channel.sendto(request, self.target)
        if duplicate:
            channel.sendto(request, self.target)
        reply, server = channel.recvfrom(4096)
        elapsed = time.monotonic_ns() - start
        require(
            elapsed < self.budget * 1_000_000_000, ("exceeded retry budget", elapsed)
        )
        require(
            server == self.target and len(reply) >= 20 and reply[1] == request[1],
            "unexpected RADIUS response",
        )
        require(len(reply) == int.from_bytes(reply[2:4], "big"), "bad reply length")
        channel.sendto(reply, client)
        measurement(
            test="T12",
            request=self.kind,
            reply_code=reply[0],
            duration_ns=elapsed,
            budget_s=self.budget,
        )
        if duplicate:
            before = (JOURNAL / "cache").read_bytes()
            time.sleep(0.03)
            channel.sendto(request, self.target)
            again, peer = channel.recvfrom(4096)
            require(
                peer == self.target and again == reply, "retransmit changed response"
            )
            require(before == (JOURNAL / "cache").read_bytes(), "retry extended cache")
        channel.settimeout(0.02)
        try:
            channel.recvfrom(4096)
        except TimeoutError:
            return
        raise AssertionError("unexpected additional RADIUS exchange")


def send(policy, packet, kind="auth", wifi=False, duplicate=False):
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "isolated only",
    )
    source = WIFI if wifi else WIRED
    exchange = Exchange(policy, kind, source)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind((source, 0))
        # radclient constructs and authenticates the messages. The local
        # relay measures the actual datagrams, rejects extra requests and
        # enforces the NAS budget independently of client timers or logs.
        address = f"{source}:{relay.getsockname()[1]}"
        command = [
            "/usr/bin/radclient",
            "-x",
            "-r",
            "2",
            "-t",
            str(exchange.budget + 1),
            address,
            kind,
            ("B" if wifi else "A") * 32,
        ]
        with subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as client:
            try:
                client.stdin.write(
                    packet
                    + "Message-Authenticator = 0x00\nPacket-Src-IP-Address = "
                    + source
                    + "\n"
                )
                client.stdin.close()
                client.stdin = None
                exchange.relay(relay, duplicate)
                output, _ = client.communicate(timeout=2)
            finally:
                if client.poll() is None:
                    client.kill()
    responses = [part for part in output.splitlines() if "Received " in part]
    require(
        len(responses) == 1,
        (kind, "client validation", client.returncode, len(responses)),
    )
    return output.split("Received ", 1)[1]


def login(policy, n, port, expected, vlan=None, ssid="", extra="", duplicate=False):
    mac = f"02ABCDEF{n:04d}"
    fields = (
        f'User-Name = "{mac}"\nUser-Password = "{mac}"\nCalling-Station-Id = "{mac}"\n'
    )
    if port is not None:
        fields += f"NAS-Port = {port}\n"
    if ssid:
        fields += f'Called-Station-Id = "02-00-00-00-00-01:{ssid}"\n'
    output = send(policy, fields + extra, wifi=bool(ssid), duplicate=duplicate)
    require(
        output.startswith("Access-" + expected),
        ("unexpected proxy decision", n, port, bool(ssid), expected),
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


def proof(incarnation, lifetime_ms=120_000):
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    Path("/run/lanrith-radius-ports.json").write_text(
        json.dumps(
            {
                "fixed": {
                    "network": "devices",
                    "incarnation": incarnation,
                    "valid_until_ms": now + lifetime_ms,
                }
            }
        )
    )


@contextmanager
def invalid_response(policy):
    # A local dummy provider returns a truncated response to its only
    # transaction. It must never qualify as evidence of a timeout.
    # Loading the dummy driver in a clean guest can also create dummy0.
    links = json.loads(subprocess.check_output(["ip", "-j", "-d", "link"]))
    devices = {
        row["ifname"]: row.get("linkinfo", {}).get("info_kind")
        for row in links
        if row["ifname"] != "lo"
    }
    expected = {"lan": "dummy", "lan.1": "vlan", "lan.22": "vlan"}
    require(
        devices in [expected, expected | {"dummy0": "dummy"}], ("not isolated", devices)
    )
    (route,) = json.loads(
        subprocess.check_output(
            ["ip", "-j", "route", "get", policy["proxy"]["address"]]
        )
    )
    require(
        route["dev"] == "lo" and route["type"] == "local", "loopback provider required"
    )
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
def link_observer():
    """Activate the paired host link service in the disposable non-systemd guest."""
    unit = Path("/work/usr/lib/systemd/system/lanrith-radius-links.service")
    if not unit.exists():
        # Earlier platforms performed these checks inside the RADIUS process.
        yield
        return
    require(
        f"ExecStart={MODULE} links" in unit.read_text().splitlines(), "link observer"
    )
    path = Path("/run/lanrith-radius-links.sock")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        shutil.chown(path, "root", "freerad")
        path.chmod(0o660)
        listener.listen(64)
        activate = """
import os, sys
fd = int(sys.argv[1])
os.dup2(fd, 3)
os.set_inheritable(3, True)
if fd != 3:
    os.close(fd)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
os.execv(sys.argv[2], sys.argv[2:])
"""
        process = subprocess.Popen(
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                activate,
                str(listener.fileno()),
                MODULE,
                "links",
            ],
            user=65534,
            group=65534,
            extra_groups=[],
            pass_fds=(listener.fileno(),),
        )
        try:
            with socket.socket(socket.AF_UNIX) as check:
                check.settimeout(10)
                check.connect(str(path))
                require(bool(check.recv(1)), "link observer startup")
            yield
            require(process.poll() is None, "link observer exited")
        finally:
            process.terminate()
            process.wait(timeout=5)
            path.unlink()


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
    with link_observer(), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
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


def check_selectors(policy):
    """Only exact trusted attachments may trigger an upstream transaction."""
    mac = "02ABCDEF0002"
    identity = (
        f'User-Name = "{mac}"\nUser-Password = "{mac}"\nCalling-Station-Id = "{mac}"\n'
    )
    for value in ["Guest", "02:00:00:00:00:01:Guest", "02-00-00-00-00-01:Guest"]:
        answer = send(
            policy,
            identity
            + f'Called-Station-Id = "{value}"\nNAS-Port-Type = Wireless-802.11\n',
            wifi=True,
        )
        require(answer.startswith("Access-Accept"), "valid SSID refused")

    upstream = UPSTREAM.with_suffix(".log")
    before = upstream.read_text().count("Received Access-Request")
    cursor = len(journal())
    for fields in [
        'Called-Station-Id = "ordinary-literal!:Guest"\n',
        'Called-Station-Id = "02-00-00-00-00-XX:Guest"\n',
        'Called-Station-Id = "02-00:00-00-00-01:Guest"\n',
        'Called-Station-Id = "guest"\n',
        'Called-Station-Id = "Guest"\nNAS-Port-Type = Ethernet\n',
        'Called-Station-Id = "Guest"\nCalled-Station-Id = "Camera"\n',
        'Called-Station-Id = "Guest"\nNAS-Port-Type = Wireless-802.11\nNAS-Port-Type = Ethernet\n',
    ]:
        answer = send(policy, identity + fields, wifi=True)
        require(answer.startswith("Access-Reject"), ("ambiguous SSID accepted", fields))
    login(policy, 2, 6, "Reject", extra="NAS-Port-Type = Wireless-802.11\n")
    station = f'Calling-Station-Id = "{mac}"\n'
    for case, invalid in [
        ("absent station", identity.replace(station, "")),
        ("ambiguous station", identity + station),
        (
            "conflicting station",
            identity.replace(station, 'Calling-Station-Id = "02ABCDEF0004"\n'),
        ),
        ("duplicate identity", identity + f'User-Name = "{mac}"\n'),
        ("unsupported service", identity + "Service-Type = Framed-User\n"),
    ]:
        answer = send(policy, invalid + "NAS-Port = 6\n")
        require(answer.startswith("Access-Reject"), ("invalid fixture accepted", case))
    require(
        upstream.read_text().count("Received Access-Request") == before
        and len(journal()) == cursor,
        "ambiguous attachment reached the provider",
    )
    print(
        "T12 literal and BSSID-prefixed SSIDs, media and ambiguity checks passed",
        flush=True,
    )


def link(*args):
    subprocess.run(["ip", "link", *args], check=True)


def vlan(number, tag):
    name = f"lan.{number}"
    link("add", "link", "lan", "name", name, "type", "vlan", "id", str(tag))
    link("set", name, "up")


def mappings(policy):
    # Make one configured mapping disappear and return under the wrong tag.
    # A working network on the same switch must stay available throughout.
    login(policy, 1, 5, "Accept", 22)
    login(policy, 1, 6, "Accept")
    link("set", "lan.22", "down")
    for port in [5, 6]:
        login(policy, 1, port, "Reject")
    login(policy, 4, 6, "Reject")
    login(policy, 2, 6, "Reject")
    login(policy, 2, None, "Reject", ssid="Guest")
    login(policy, 5, 5, "Accept", 1)
    login(policy, 5, None, "Accept", ssid="Camera")
    link("del", "lan.22")
    vlan(22, 23)
    login(policy, 1, 6, "Reject")
    login(policy, 1, 5, "Reject")
    login(policy, 2, None, "Reject", ssid="Guest")
    link("del", "lan.22")
    vlan(22, 22)
    login(policy, 2, None, "Accept", 22, ssid="Guest")
    login(policy, 4, 6, "Accept")
    print("T12 unavailable, mismatched and restored live VLANs passed", flush=True)


def isolated_links():
    """A RADIUS process without host interfaces must still see the signed VLANs."""
    if not Path("/work/usr/lib/systemd/system/lanrith-radius-links.service").exists():
        return
    probe = """
import json, os, pwd, socket, sys
from pathlib import Path
sys.path.insert(0, "/usr/lib/lanrith")
from lanrith.runtime.radius import links
policy = json.loads(Path("/usr/share/lanrith/radius.json").read_bytes())
user = pwd.getpwnam("freerad")
os.unshare(os.CLONE_NEWNET)
os.setgroups([])
os.setgid(user.pw_gid)
os.setuid(user.pw_uid)
if [name for _, name in socket.if_nameindex()] != ["lo"]:
    raise RuntimeError("unexpected guest interface")
for scope in policy["scopes"].values():
    if not scope["networks"] or links.current(scope)["networks"] != scope["networks"]:
        raise RuntimeError("host VLANs unavailable inside RADIUS namespace")
"""
    subprocess.run(["/usr/bin/python3", "-I", "-c", probe], check=True)


def main():
    policy = prepare()
    link("add", "lan", "type", "dummy")
    link("set", "lan", "up")
    vlan(1, 1)
    vlan(22, 22)
    proof("port-a")
    with reply_observer(), daemon(PROXY):
        isolated_links()
        with daemon(UPSTREAM):
            success = login(policy, 1, 5, "Accept", 22, duplicate=True)
            require(len(journal()) == 1, "duplicate admission")
            require(
                UPSTREAM.with_suffix(".log")
                .read_text()
                .count("Received Access-Request")
                == 1,
                "wrong upstream transaction count",
            )
            account(policy, success)
            for tag in [16, 17]:
                login(policy, tag, 5, "Accept", 22)
                login(policy, tag, 6, "Accept")
                require(
                    journal()[-1]["event"]["admission"]["supplied_vlan"] == 22,
                    "tagged receipt",
                )
            for tag in [18, 19, 20]:
                login(policy, tag, 5, "Reject")
                login(policy, tag, 6, "Reject")
                login(policy, tag, None, "Reject", ssid="Camera")
            print("T12 coherent, mismatched and duplicate VLAN tags passed", flush=True)
            mappings(policy)
        login(policy, 1, 5, "Reject")
        login(policy, 1, 6, "Reject")
        with daemon(UPSTREAM):
            login(policy, 1, 5, "Accept", 22)
            login(policy, 8, 5, "Accept", 22)
            limited = login(policy, 9, 5, "Accept", 22)
            require("Session-Timeout = 1" in limited, "missing session limit")
            require(
                journal()[-1]["event"]["admission"]["session_limit_s"] == 1,
                "missing session limit receipt",
            )
            proof("port-a")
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
            check_selectors(policy)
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
        # Reconfirm the current fixed placement separately from the cache
        # deadline. An expired independent observation must never suffice.
        proof("port-a")
        login(policy, 1, 6, "Accept")
        proof("port-b")
        login(policy, 1, 6, "Reject")
        login(policy, 2, 6, "Reject")
        with daemon(UPSTREAM):
            login(policy, 1, 6, "Accept")
            login(policy, 1, 5, "Accept", 22)
        proof("port-b", lifetime_ms=0)
        login(policy, 1, 6, "Reject")
        proof("port-b")
        login(policy, 1, 6, "Reject")
        with daemon(UPSTREAM):
            login(policy, 1, 6, "Accept")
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
