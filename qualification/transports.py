"""Standard protocol endpoints for private, synthetic test links only."""

import selectors
import socket

# Experimental IP protocol, no transport ports and no implied reverse exchange.
PORTLESS = 253
SCTP = 132


def configure(peer, version, local):
    af = socket.AF_INET6 if version == 6 else socket.AF_INET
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


def exercise(peer, operation, version, local, remote, token, source=0):
    af = socket.AF_INET6 if version == 6 else socket.AF_INET
    payload = token.encode()
    if operation == "configure":
        configure(peer, version, local)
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
