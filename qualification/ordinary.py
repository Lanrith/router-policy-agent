"""Exercise installed DHCP, DNS and NTP services inside an isolated NAS peer."""

import json
import secrets
import socket
import struct
import subprocess
import time


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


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
