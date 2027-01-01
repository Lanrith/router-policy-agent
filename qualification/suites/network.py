"""Private synthetic peers, socket operations and ordinary service checks for the guest."""

import json
import os
import secrets
import selectors
import socket
import struct
import subprocess
import sys
import time
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path


class Deliveries:
    """Bound synthetic receipt history and keep each control lookup constant time."""

    def __init__(self):
        self.recent = OrderedDict()

    def append(self, receipt):
        port, token = receipt
        self.recent.setdefault(token, []).append(port)
        if len(self.recent) > 4096:
            self.recent.popitem(last=False)

    def lookup(self, token):
        return self.recent.get(token, [])


def measurement(**fields):
    """Emit a complete machine-readable observation before the next lab step."""
    print(json.dumps(fields), flush=True)


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


def isolated():
    require(
        os.getpid() == 1 or os.environ.get("POLICY_ISOLATED_TEST") == "yes",
        "Guest only",
    )
    require(
        os.geteuid() == 0 and os.listdir("/sys/class/net") == ["lo"],
        "Isolated loopback required",
    )


def run(*args, **kw):
    return subprocess.run(
        args, check=True, text=True, stdout=subprocess.PIPE, **kw
    ).stdout


def ip(*args):
    return run("ip", *args)


def endpoint(index, version):
    return (
        ["192.0.2.2", "198.51.100.2", "10.20.30.2"]
        if version == 4
        else ["fd00:1::2", "fd00:2::2", "fd00:3::2"]
    )[index]


def mac(index):
    return "02:00:00:00:00:0" + str(index + 2)


def vlan(peer, index, link, address):
    """Attach both ends of the private trunk to the same tagged network."""
    vid = str(link["vlan"])
    tag = f"peer{index}.{vid}"
    suffix = ("type", "vlan", "id", vid)
    ip("link", "add", "link", link["parent"], "name", link["interface"], *suffix)
    ip("link", "set", link["interface"], "up")
    ask(peer, "ip", "link", "add", "link", f"peer{index}", "name", tag, *suffix)
    ask(peer, "ip", "link", "set", tag, "address", address, "up")
    return tag


def family(version):
    return socket.AF_INET if version == 4 else socket.AF_INET6


class Peer:
    def __init__(self, index):
        self.index = index
        self.datagrams = {}
        self.clients = {}
        self.accepted = OrderedDict()
        self.history = Deliveries()
        self.count = 0
        self.selector = selectors.DefaultSelector()
        self.selector.register(sys.stdin, selectors.EVENT_READ, self.request)

    def configure(self):
        index = self.index
        dev = f"peer{index}"
        ip("link", "set", "lo", "up")
        ip("link", "set", dev, "address", mac(index), "up")
        ip("addr", "add", endpoint(index, 4) + "/24", "dev", dev)
        ip("-6", "addr", "add", endpoint(index, 6) + "/64", "dev", dev, "nodad")
        for version in (4, 6):
            gateway = endpoint(index, version)[:-1] + "1"
            ip(
                "-" + str(version),
                "route",
                "add",
                "default",
                "via",
                gateway,
                "dev",
                dev,
            )
            self.listen(version, endpoint(index, version))
        return True

    def listen(self, version, address):
        for port in (443, 444, 9000, 9001, 9002, 9003, 9004, 9010, 9011):
            tcp = port in (443, 444, 9010, 9011)
            sock = socket.socket(
                family(version), socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
            )
            if version == 6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, port))
            if tcp:
                sock.listen(16)
            else:
                self.datagrams[version, port] = sock
            self.selector.register(
                sock, selectors.EVENT_READ, self.accept if tcp else self.echo
            )
        return True

    def echo(self, sock):
        data, addr = sock.recvfrom(8192)
        self.history.append((sock.getsockname()[1], data.decode()))
        sock.sendto(data, addr)

    def accept(self, sock):
        client, _ = sock.accept()
        self.selector.register(client, selectors.EVENT_READ, self.stream)

    def stream(self, sock):
        try:
            data = sock.recv(1024)
            if data:
                token = data.decode()
                self.history.append((sock.getsockname()[1], token))
                self.accepted[token] = sock
                if len(self.accepted) > 4096:
                    self.accepted.popitem(last=False)
                sock.sendall(data)
                return
        except OSError:
            pass
        self.selector.unregister(sock)
        sock.close()

    def push(self, reference, token):
        """Send independent application data on an already accepted stream."""
        # The router may apply source NAT on the translated leg. Identify
        # the accepted socket by the first request actually delivered to it.
        stream = self.accepted.get(reference)
        if stream is None:
            return False
        try:
            stream.sendall(token.encode())
            return True
        except OSError:
            return False

    def receive(self, version, port, source, target, address, token):
        """Return whether the original client received this independent reply."""
        stream = self.clients[(version, port, source, target, address)]
        try:
            data = stream.recv(1024)
        except TimeoutError:
            return False
        require(data == token.encode(), "unexpected application bytes")
        return True

    def probe(self, version, port, timeout=0.18, source=0, target=None, address=None):
        """Send a positive control concurrently. Observe replies on both sockets."""
        self.count += 1
        token = f"{self.index}-{self.count}"
        remote = target or endpoint(1 - self.index, version)
        with selectors.DefaultSelector() as watches:
            for which in [9001, port]:
                tcp = which in (443, 444, 8443, 8444, 8445, 9010, 9011)
                local = 0 if which == 9001 else source
                key = version, which, local, remote, address
                if key not in self.clients:
                    sock = socket.socket(
                        family(version),
                        socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM,
                    )
                    sock.settimeout(timeout)
                    sock.bind((address or endpoint(self.index, version), local))
                    if tcp:
                        try:
                            sock.connect((remote, which))
                        except OSError:
                            sock.close()
                            continue
                    self.clients[key] = sock
                sock = self.clients[key]
                try:
                    if tcp:
                        sock.sendall(token.encode())
                    else:
                        sock.sendto(token.encode(), (remote, which))
                    watches.register(sock, selectors.EVENT_READ, which)
                except OSError:
                    continue
            received = []
            end = time.monotonic() + timeout
            while len(received) < 2 and time.monotonic() < end:
                for event, _ in watches.select(max(0, end - time.monotonic())):
                    try:
                        data = event.fileobj.recv(1024)
                    except OSError:
                        continue
                    if data == token.encode():
                        received.append(event.data)
                        watches.unregister(event.fileobj)
            return [token, received]

    def request(self, stream):
        data = stream.readline()
        if not data:
            sys.exit(0)
        name, *args = json.loads(data)
        if name == "configure":
            result = self.configure()
        elif name == "listen":
            result = self.listen(*args)
        elif name == "probe":
            result = self.probe(*args)
        elif name == "push":
            result = self.push(*args)
        elif name == "receive":
            result = self.receive(*args)
        elif name == "delivery":
            result = self.history.lookup(args[0])
        elif name == "ping":
            result = (
                subprocess.run(
                    [
                        "ping",
                        "-" + str(args[0]),
                        "-c",
                        "1",
                        "-W",
                        "1",
                        *(["-e", str(args[2])] if len(args) > 2 else []),
                        args[1],
                    ],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).returncode
                == 0
            )
        elif name == "dhcp":
            result = dhcp(*args)
        elif name == "services":
            result = services(*args)
        elif name == "transport":
            result = transport(self, *args)
        elif name == "ip":
            result = ip(*args)
        else:
            raise ValueError(name)
        print(json.dumps(result), flush=True)

    def serve(self):
        print(json.dumps("isolated"), flush=True)
        while True:
            for event, _ in self.selector.select():
                event.data(event.fileobj)


def ask(peer, *args):
    peer.stdin.write(json.dumps(args) + "\n")
    peer.stdin.flush()
    line = peer.stdout.readline()
    require(line, ("endpoint exited", peer.poll()))
    return json.loads(line)


def probe(
    peers,
    origin,
    version,
    port,
    expected,
    timeout=0.18,
    source=0,
    target=None,
    *,
    destination=None,
    delivered_port=None,
    address=None,
    expected_reply=None,
):
    stamp = time.monotonic_ns()
    token, replies = ask(
        peers[origin], "probe", version, port, timeout, source, target, address
    )
    expected_reply = expected if expected_reply is None else expected_reply
    destination = 1 - origin if destination is None else destination
    received_port = delivered_port or port
    delivered = ask(peers[destination], "delivery", token)
    for direction, ports in [("request", delivered), ("reply", replies)]:
        require(
            9001 in ports,
            ("simultaneous static control failed", direction, version, port),
        )
        verdict = expected if direction == "request" else expected_reply
        require(
            ((received_port if direction == "request" else port) in ports) == verdict,
            ("packet mismatch", origin, version, port, expected, direction, ports),
        )
    measurement(
        sequence=token,
        start_ns=stamp,
        finish_ns=time.monotonic_ns(),
        initiator=origin,
        source=address or endpoint(origin, version),
        source_port=source,
        target=target or endpoint(destination, version),
        expected_reply=expected_reply,
        family=version,
        port=port,
        expected=expected,
        service=received_port,
        destination=destination,
        delivered=received_port in delivered,
        replied=port in replies,
        control=True,
    )


@contextmanager
def topology(count=2):
    isolated()
    peers = []
    try:
        for index in range(count):
            peer = subprocess.Popen(
                [sys.executable, __file__, str(index)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            peers.append(peer)
            require(
                json.loads(peer.stdout.readline()) == "isolated", "endpoint startup"
            )
            lan = f"lan{index}"
            device = f"peer{index}"
            ip("link", "add", lan, "type", "veth", "peer", "name", device)
            ip("link", "set", device, "netns", str(peer.pid))
            ip("link", "set", lan, "up")
            ip("addr", "add", endpoint(index, 4)[:-1] + "1/24", "dev", lan)
            ip(
                "-6",
                "addr",
                "add",
                endpoint(index, 6)[:-1] + "1/64",
                "dev",
                lan,
                "nodad",
            )
            require(ask(peer, "configure"), "configuration")
            # Synthetic links have fixed neighbours. This is test topology
            # setup only. Neither service nor policy learns from these entries.
            for version in (4, 6):
                addr = endpoint(index, version)
                ip(
                    "neigh",
                    "replace",
                    addr,
                    "lladdr",
                    mac(index),
                    "nud",
                    "permanent",
                    "dev",
                    lan,
                )
                gateway_mac = Path(f"/sys/class/net/{lan}/address").read_text().strip()
                ask(
                    peer,
                    "ip",
                    "neigh",
                    "replace",
                    addr[:-1] + "1",
                    "lladdr",
                    gateway_mac,
                    "nud",
                    "permanent",
                    "dev",
                    device,
                )
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
        from . import roles

        with roles.clients():
            yield peers
    finally:
        for peer in peers:
            peer.terminate()
            peer.wait(timeout=5)


def options(message):
    require(message[236:240] == b"\x63\x82\x53\x63", "DHCP cookie")
    result = {}
    offset = 240
    while offset < len(message):
        tag = message[offset]
        offset += 1
        if tag == 255:
            return result
        if tag:
            length = message[offset]
            offset += 1
            require(tag not in result and offset + length <= len(message), "option")
            result[tag] = message[offset : offset + length]
            offset += length
    raise ValueError("No end of options")


def broadcast(sock, mac, message):
    """The client has no IPv4 address on this VLAN until the ACK."""
    udp = struct.pack("!HHHH", 68, 67, 8 + len(message), 0) + message
    header = struct.pack(
        "!BBH4xBBH4s4s", 0x45, 0, 20 + len(udp), 64, 17, 0, b"\0" * 4, b"\xff" * 4
    )
    checksum = sum(struct.unpack("!10H", header))
    while checksum > 65535:
        checksum = (checksum & 65535) + (checksum >> 16)
    ip = header[:10] + struct.pack("!H", 65535 - checksum) + header[12:]
    sock.send(b"\xff" * 6 + mac + b"\x08\x00" + ip + udp)


def dhcp(interface, address):
    """Broadcast DISCOVER/REQUEST, then renew with ciaddr and unicast."""
    mac = bytes.fromhex(
        json.loads(
            subprocess.check_output(["ip", "-j", "link", "show", "dev", interface])
        )[0]["address"].replace(":", "")
    )
    transaction = secrets.token_bytes(4)
    gateway = "192.168.22.1" if interface == "peer0.22" else "192.168.10.1"
    if address:
        channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        channel.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0"
        )
        channel.bind((address, 68))
    else:
        channel = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        channel.bind((interface, 0x0800))
    with channel as sock:

        def exchange(kind, want, extra=b""):
            header = struct.pack(
                "!4B4sHH4s12x16s192x",
                1,
                1,
                6,
                0,
                transaction,
                0,
                0 if address else 0x8000,
                socket.inet_aton(address or "0.0.0.0"),
                mac,
            )
            payload = (
                header
                + b"\x63\x82\x53\x63\x35\x01"
                + bytes([kind])
                + b"\x3d\x07\x01"
                + mac
                + b"\x37\x04\x01\x03\x06\x2a"
                + extra
                + b"\xff"
            )
            payload = payload.ljust(300, b"\0")
            if address:
                sock.sendto(payload, (gateway, 67))
            else:
                broadcast(sock, mac, payload)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                sock.settimeout(max(0.01, deadline - time.monotonic()))
                message, peer = sock.recvfrom(2048)
                if not address:
                    if (
                        len(message) < 42
                        or message[23] != 17
                        or message[34:38] != b"\x00\x43\x00\x44"
                    ):
                        continue
                    peer = (socket.inet_ntoa(message[26:30]), 67)
                    message = message[42:]
                if message[4:8] != transaction or message[28:34] != mac:
                    continue
                opts = options(message)
                require(
                    peer == (gateway, 67)
                    and message[0] == 2
                    and opts[53] == bytes([want])
                    and opts[54] == socket.inet_aton(gateway),
                    ("DHCP reply", kind, peer),
                )
                return message[16:20], opts
            raise TimeoutError("DHCP response")

        extra = b""
        if not address:
            offered, opts = exchange(1, 2)
            extra = b"\x32\x04" + offered + b"\x36\x04" + opts[54]
        lease, opts = exchange(3, 5, extra)
        require(
            lease == (socket.inet_aton(address) if address else offered),
            "lease mismatch",
        )
        require(
            int.from_bytes(opts[51]) > 60 and socket.inet_ntoa(opts[3]) == gateway,
            "lease parameters",
        )
        return [socket.inet_ntoa(item) for item in (lease, opts[6], opts[42])]


def query(source, server, port, packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((source, 0))
        sock.settimeout(2)
        sock.connect((server, port))
        sock.send(packet)
        return sock.recv(2048)


def services(lease):
    source, dns, ntp = lease
    nonce = secrets.token_bytes(2)
    packet = (
        nonce
        + b"\x01\x00\x00\x01"
        + b"\x00" * 6
        + b"\x06router\x04test\x00\x00\x01\x00\x01"
    )
    answer = query(source, dns, 53, packet)
    require(
        answer[:2] == nonce
        and answer[2] & 128
        and answer[3] & 15 == 0
        and answer[6:8] == b"\x00\x01"
        and answer[-4:] == socket.inet_aton("192.168.22.1"),
        "DNS answer",
    )
    nonce = secrets.token_bytes(8)
    answer = query(source, ntp, 123, b"\x23" + b"\0" * 39 + nonce)
    require(
        len(answer) == 48
        and answer[0] & 7 == 4
        and 0 < answer[1] < 16
        and answer[24:32] == nonce
        and any(answer[40:48]),
        "NTP response",
    )
    return True


# Experimental IP protocol, no transport ports and no implied reverse exchange.
PORTLESS = 253
SCTP = 132


def configure_transport(peer, version, local):
    af = family(version)
    listener = socket.socket(af, socket.SOCK_STREAM, SCTP)
    listener.bind((local, 9200))
    listener.listen(4)
    peer.selector.register(listener, selectors.EVENT_READ, peer.accept)
    raw = socket.socket(af, socket.SOCK_RAW, PORTLESS)
    raw.bind((local, 0))

    def receive(sock):
        data, _ = sock.recvfrom(8192)
        if version == 4:
            data = data[(data[0] & 15) * 4 :]
        peer.history.append((PORTLESS, data.decode()))

    peer.selector.register(raw, selectors.EVENT_READ, receive)
    peer.datagrams[version, PORTLESS] = raw


def transport(peer, operation, version, local, remote, token, source=0):
    af = family(version)
    payload = token.encode()
    if operation == "configure":
        configure_transport(peer, version, local)
        return True
    if operation == "portless":
        return peer.datagrams[version, PORTLESS].sendto(payload, (remote, 0)) == len(
            payload
        )
    if operation == "reverse":
        return peer.datagrams[version, 9000].sendto(payload, (remote, source)) == len(
            payload
        )
    if operation == "receive":
        client = peer.clients[version, 9000, source, remote, None]
        client.settimeout(0.2)
        try:
            data, addr = client.recvfrom(8192)
            return data == payload and addr[:2] == (remote, 9000)
        except TimeoutError:
            return False
    if operation == "sctp":
        with socket.socket(af, socket.SOCK_STREAM, SCTP) as client:
            client.settimeout(0.3)
            client.bind((local, source))
            try:
                client.connect((remote, 9200))
                client.sendall(payload)
                return client.recv(1024) == payload
            except OSError:
                return False
    with socket.socket(af, socket.SOCK_DGRAM) as client:
        client.settimeout(0.25)
        client.bind((local, source))
        if operation == "large":
            # Ask the sender's own network stack to fragment this datagram.
            level, option = (
                (socket.IPPROTO_IP, 10) if version == 4 else (socket.IPPROTO_IPV6, 23)
            )
            client.setsockopt(level, option, 0)
            payload = payload.ljust(4096, b"0")
        elif operation == "extension":
            client.setsockopt(
                socket.IPPROTO_IPV6,
                socket.IPV6_DSTOPTS,
                bytes([17, 0, 1, 4, 0, 0, 0, 0]),
            )
        elif operation == "unreachable":
            client.connect((remote, 9222))
            client.send(payload)
            try:
                client.recv(128)
            except ConnectionRefusedError:
                return True
            except TimeoutError:
                return False
            return False
        else:
            raise ValueError(operation)
        client.sendto(payload, (remote, 9000))
        try:
            return client.recv(8192) == payload
        except TimeoutError:
            return False


if __name__ == "__main__":
    os.unshare(os.CLONE_NEWNET)
    Peer(int(sys.argv[1])).serve()
