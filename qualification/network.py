"""Root-only guest harness. Each endpoint lives in a distinct private network."""

import json
import os
import selectors
import socket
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
        elif name in ("dhcp", "services"):
            import ordinary

            result = getattr(ordinary, name)(*args)
        elif name == "transport":
            from transports import exercise

            result = exercise(self, *args)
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
    print(
        json.dumps(
            {
                "sequence": token,
                "start_ns": stamp,
                "finish_ns": time.monotonic_ns(),
                "initiator": origin,
                "source": address or endpoint(origin, version),
                "source_port": source,
                "target": target or endpoint(destination, version),
                "expected_reply": expected_reply,
                "family": version,
                "port": port,
                "expected": expected,
                "service": received_port,
                "destination": destination,
                "delivered": received_port in delivered,
                "replied": port in replies,
                "control": True,
            }
        ),
        flush=True,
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
        from qualification import roles

        with roles.clients():
            yield peers
    finally:
        for peer in peers:
            peer.terminate()
            peer.wait(timeout=5)


if __name__ == "__main__":
    os.unshare(os.CLONE_NEWNET)
    Peer(int(sys.argv[1])).serve()
