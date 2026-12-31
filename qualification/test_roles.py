"""Check fixture process separation over private local sockets."""

import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from qualification import roles


class GuestRoles(unittest.TestCase):
    def test_reuse_identity_without_sharing_streams_or_changing_parent(self):
        uid, gid = os.geteuid(), os.getegid()
        if uid == 0:
            uid, gid = 65534, 65534
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory.chmod(0o755)
        path = directory / "fixture"
        server = self.enterContext(socket.socket(socket.AF_UNIX))
        server.bind(str(path))
        if os.geteuid() == 0:
            os.chown(path, uid, gid)
        server.listen(1)
        server.settimeout(5)
        parent = os.geteuid(), os.getegid()
        observed = []
        ready, stop = threading.Event(), threading.Event()

        def sample():
            while not stop.wait(0.001):
                observed.append((os.geteuid(), os.getegid()))
                ready.set()

        worker = threading.Thread(target=sample)
        worker.start()
        try:
            self.assertTrue(ready.wait(2))
            peers = set()
            with (
                patch.object(os, "seteuid", side_effect=AssertionError),
                patch.object(os, "setegid", side_effect=AssertionError),
                roles.clients(),
            ):
                for index in range(8):
                    with (
                        roles.connect(path, uid, gid) as stream,
                        server.accept()[0] as remote,
                    ):
                        remote.settimeout(5)
                        credential = remote.getsockopt(
                            socket.SOL_SOCKET, socket.SO_PEERCRED, 12
                        )
                        pid, user, group = struct.unpack("3i", credential)
                        self.assertNotEqual(pid, os.getpid())
                        self.assertEqual((user, group), (uid, gid))
                        peers.add(pid)
                        self.assertFalse(stream.get_inheritable())
                        stream.sendall(bytes([index]))
                        self.assertEqual(remote.recv(1), bytes([index]))
            self.assertEqual(len(peers), 1)
            with self.assertRaises(ChildProcessError):
                os.waitpid(peers.pop(), os.WNOHANG)
        finally:
            stop.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(set(observed), {parent})


class FixtureIsolation(unittest.TestCase):
    def test_provider_worker_only_needs_readable_programs(self):
        from qualification.provider_host import role_modules

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        harness = root / "qualification"
        harness.mkdir(mode=0o700)
        library = root / "work/usr/lib/lanrith/lanrith/runtime/radius"
        library.mkdir(parents=True)
        modules = (
            harness / "roles.py",
            library / "__init__.py",
            library / "journal.py",
        )
        private = (root / "work/inputs", harness / "data", root / "credential")
        for path in (*modules, *private):
            path.touch(mode=0o600)
        role_modules(root)

        for path in modules:
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        for path in private:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((root / "work").stat().st_mode & 0o777, 0o711)
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)

    def test_provider_sampling_is_independent_and_propagates_failures(self):
        from types import SimpleNamespace

        from qualification.provider_traffic import Evidence

        started = threading.Event()

        def failure():
            started.set()
            raise OSError("unavailable")

        with (
            self.assertRaises(OSError),
            Evidence.continuous(SimpleNamespace(sample=failure)),
        ):
            self.assertTrue(started.wait(2))


class ServiceSampling(unittest.TestCase):
    def test_sampler_keeps_running_during_foreground_work_and_fails_closed(self):
        from qualification import service

        failed = threading.Event()

        def stop():
            failed.set()
            raise OSError("sample unavailable")

        with (
            self.assertRaises(OSError),
            patch.object(service, "refresh", side_effect=stop),
            service.samples(),
        ):
            self.assertTrue(failed.wait(2))

    def test_only_the_first_post_overload_connection_can_wait_for_a_slot(self):
        from qualification import service

        with (
            patch.object(service, "refresh"),
            patch.object(service, "health") as health,
        ):
            health.side_effect = [BlockingIOError(), {"ready": True}]
            self.assertEqual(service.wait_for(bool, draining=True), {"ready": True})
            for errors, draining, expected in [
                ([BlockingIOError()], False, BlockingIOError),
                ([{}, BlockingIOError()], True, BlockingIOError),
                ([ConnectionRefusedError()], True, ConnectionRefusedError),
            ]:
                health.side_effect = errors
                with self.assertRaises(expected):
                    service.wait_for(bool, draining=draining)
