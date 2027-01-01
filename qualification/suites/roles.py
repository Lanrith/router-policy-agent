"""Keep synthetic Unix clients in their own identities for one guest topology."""

import json
import os
import socket
import subprocess
import sys
import threading
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar

_ACTIVE = ContextVar("guest_roles")


@contextmanager
def clients():
    """Start each client once and reap it before dismantling the test network."""
    with ExitStack() as stack:
        token = _ACTIVE.set((stack, {}))
        try:
            yield
        finally:
            _ACTIVE.reset(token)


@contextmanager
def _worker(uid, gid, destination):
    # Only the local control socket crosses into the child. No fixture
    # payload goes into arguments, error output or the environment.
    channel, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with channel, child:
        channel.settimeout(5)
        process = subprocess.Popen(
            [sys.executable, "-I", "-S", __file__, destination],
            user=uid,
            group=gid,
            extra_groups=() if os.geteuid() == 0 else None,
            stdin=child,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child.close()
        try:
            if channel.recv(16) != b"ready":
                raise RuntimeError("fixture identity unavailable")
            yield channel
        finally:
            channel.close()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if process.returncode != 0 and sys.exc_info()[0] is None:
                raise RuntimeError("fixture worker failed")


def _client(uid, gid, destination):
    stack, workers = _ACTIVE.get()
    key = uid, gid, destination
    if key not in workers:
        workers[key] = stack.enter_context(_worker(*key))
    return workers[key]


def connect(path, uid, gid):
    """Return a fresh stream connected under the requested test peer identity."""
    if uid == 0 and os.geteuid() == 0:
        stream = socket.socket(socket.AF_UNIX)
        try:
            stream.settimeout(4)
            stream.connect(str(path))
        except BaseException:
            stream.close()
            raise
        return stream

    channel = _client(uid, gid, str(path))
    channel.sendall(b"open")
    answer, descriptors, flags, _ = socket.recv_fds(channel, 16, 1)
    if answer == b"denied" and not descriptors:
        raise PermissionError("fixture peer denied")
    if (
        answer != b"connected"
        or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
        or len(descriptors) != 1
    ):
        for fd in descriptors:
            os.close(fd)
        raise RuntimeError("missing test connection")
    stream = socket.socket(fileno=descriptors[0])
    stream.set_inheritable(False)
    stream.settimeout(4)
    return stream


def emitter(uid, gid):
    """Acquire once on the controller thread, then permit background sampling."""
    channel = _client(uid, gid, "journal")
    lock = threading.Lock()

    def append(event, received):
        with lock:
            channel.sendall(json.dumps([event, received]).encode())
            return json.loads(channel.recv(4096))

    return append


def serve(channel, destination):
    if destination == "journal":
        sys.path.insert(0, "/work/usr/lib/lanrith")
        from lanrith.runtime.radius import journal

        channel.sendall(b"ready")
        while frame := channel.recv(65536):
            event, received = json.loads(frame)
            result = journal.append("wired-switch", event, received)
            channel.sendall(json.dumps(result).encode())
        return

    channel.sendall(b"ready")
    while channel.recv(16) == b"open":
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(4)
            try:
                peer.connect(destination)
            except PermissionError:
                channel.sendall(b"denied")
                continue
            socket.send_fds(channel, [b"connected"], [peer.fileno()])


if __name__ == "__main__":
    with socket.socket(fileno=0) as control:
        serve(control, sys.argv[1])
