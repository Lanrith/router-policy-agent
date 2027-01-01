"""Unit tests for the disposable test environments and their diagnostics."""

import io
import json
import os
import socket
import struct
import tarfile
import tempfile
import threading
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from qualification import containers as lifecycle
from qualification import vm
from qualification.suites import roles
from qualification.suites.radius import failure_counts


class OfflineGuest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.base = self.work / "test.img"
        self.base.write_bytes(b"data")
        self.args = Namespace(
            work=self.work,
            base=self.base,
            suite="selfcheck",
            base_sha256=vm.digest(self.base),
            binaries=None,
            fixtures=None,
        )

    def test_guest_paths(self):
        for name in [
            "/absolute",
            "../host",
            "a/../../b",
            "TRAILER!!!",
            "dev/console",
            "bad\0name",
            "a//b",
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                vm.archive(self.work / "base.cpio.gz", {name: (0o755, b"")})

    def test_rejects_prior_receipt_on_bad_digest(self):
        receipt = self.work / "selfcheck.result.json"
        receipt.write_text('{"result":"pass"}')
        self.base.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            vm.execute(self.args)
        self.assertEqual(json.loads(receipt.read_bytes())["result"], "incomplete")

    def test_does_not_copy_links_to_private_files(self):
        self.args.fixtures = self.work / "fixtures"
        self.args.fixtures.mkdir()
        (self.args.fixtures / "key").symlink_to(self.base)
        with self.assertRaises(ValueError):
            vm.overlay(self.args)

    def test_no_network_disk_or_device_passthrough_and_no_false_success(self):
        (self.work / "initrd").write_bytes(b"fake")

        def probe(argv, **kw):
            self.assertEqual(argv[argv.index("-nic") + 1], "none")
            self.assertIn("-nodefaults", argv)
            self.assertFalse(
                {
                    "-drive",
                    "-hda",
                    "-fsdev",
                    "-virtfs",
                    "-device",
                    "-netdev",
                    "-net",
                }.intersection(argv)
            )
            kw["stdout"].write(b"POLICY_VM_PASS selfcheck\nPOLICY_VM_FAIL\n")
            return Namespace(returncode=0)

        with (
            patch.object(vm, "prepare", return_value={}),
            patch.object(vm, "overlay", return_value={}),
            patch.object(vm.subprocess, "check_output", return_value="a" * 40),
            patch.object(vm.subprocess, "run", side_effect=probe),
            self.assertRaises(RuntimeError),
        ):
            vm.execute(self.args)
        receipt = json.loads((self.work / "selfcheck.result.json").read_bytes())
        self.assertEqual(receipt["result"], "fail")
        self.assertEqual(
            receipt["console_sha256"], vm.digest(self.work / "selfcheck.log")
        )

    def test_rollback_only_passes_its_own_anonymous_volume(self):
        import os
        import stat

        self.args.suite = "rollback"
        (self.work / "initrd").write_bytes(b"fake")
        phases = []
        volume = None

        def simulate(argv, **kw):
            nonlocal volume
            (fd,) = kw["pass_fds"]
            location = f"/proc/self/fd/{fd}"
            info = os.fstat(fd)
            self.assertEqual(info.st_size, vm.STATE_BYTES)
            self.assertEqual(info.st_nlink, 0)
            self.assertIn("memfd:policy-rollback", os.readlink(location))
            self.assertTrue(stat.S_ISREG(info.st_mode))
            if argv[0] == "mke2fs":
                self.assertEqual(argv[-1], location)
                volume = info.st_ino
                os.pwrite(fd, b"test", 0)
                return None
            self.assertEqual(argv[0], "qemu-system-x86_64")
            self.assertEqual(argv[argv.index("-nic") + 1], "none")
            self.assertTrue(argv[argv.index("-icount") + 1].endswith(",sleep=on"))
            self.assertEqual(argv.count("-drive"), 1)
            self.assertEqual(
                argv[argv.index("-drive") + 1],
                f"if=none,id=history,file={location},format=raw",
            )
            self.assertEqual(
                argv[argv.index("-device") + 1],
                "virtio-blk-pci,drive=history,serial=lr-test-state",
            )
            self.assertEqual(volume, info.st_ino)
            self.assertEqual(os.pread(fd, 4, 0), b"test")
            phase = argv[-1].split("lanrith.phase=")[1]
            phases.append(phase)
            kw["stdout"].write(f"POLICY_VM_PASS rollback/{phase}\n".encode())
            return Namespace(returncode=0)

        with (
            patch.object(vm, "prepare", return_value={}),
            patch.object(vm, "overlay", return_value={}),
            patch.object(vm.subprocess, "check_output", return_value="a" * 40),
            patch.object(vm.subprocess, "run", side_effect=simulate),
            patch("builtins.print"),
        ):
            vm.execute(self.args)
        self.assertEqual(phases, ["enforce", "inert", "restore"])
        result = json.loads((self.work / "rollback.result.json").read_bytes())
        self.assertEqual(result["result"], "pass")
        inputs = json.loads((self.work / "rollback.inputs.json").read_bytes())
        self.assertEqual(inputs["cold_boots"], phases)

    def test_rollback_must_receive_each_distinct_marker(self):
        self.args.suite = "rollback"
        (self.work / "initrd").write_bytes(b"fake")

        def repeat(_args, log, *_):
            log.write(b"POLICY_VM_PASS rollback/enforce\n")
            return Namespace(returncode=0)

        with (
            patch.object(vm, "prepare", return_value={}),
            patch.object(vm, "overlay", return_value={}),
            patch.object(vm.subprocess, "check_output", return_value="a" * 40),
            patch.object(vm.subprocess, "run"),
            patch.object(vm, "boot", side_effect=repeat),
            self.assertRaises(RuntimeError),
        ):
            vm.execute(self.args)
        result = json.loads((self.work / "rollback.result.json").read_bytes())
        self.assertEqual(result["result"], "fail")


class PackageInputs(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = "1" * 40
        self.version = "1.2.3"
        self.records = {
            "THIRD-PARTY-NOTICES": {},
            "sbom.cdx.json": {},
            "security.txt": {},
        }
        self.packages = []
        for role in lifecycle.PACKAGES:
            name = f"router-policy-{role}_{self.version}_amd64.deb"
            payload = role.encode()
            (self.folder / name).write_bytes(payload)
            self.records[name] = {
                "sha256": lifecycle.digest(payload),
                "size": len(payload),
            }
            self.packages.append(name)
        self.manifest = self.folder / "component-release.json"
        self.data = {
            "schema": "lanrith-component-v1",
            "files": self.records,
            "source_commit": self.source,
            "version": self.version,
            "architecture": "amd64",
        }
        self.manifest.write_text(json.dumps(self.data))

    def bundle(self):
        return lifecycle.bundle(self.folder, self.source)

    def test_exact_payload_only(self):
        (self.folder / "unrelated").write_text("not part of the test")
        version, origin, data = self.bundle()
        self.assertEqual(self.version, version)
        self.assertEqual(origin, lifecycle.digest(self.manifest.read_bytes()))
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertCountEqual(
                archive.getnames(), [*self.packages, "camera.json", "disabled.json"]
            )
            self.assertTrue(all(item.isfile() for item in archive))
        self.assertEqual(self.bundle()[2], data)

    def test_commit_architecture_schema_and_package_list(self):
        for change in (
            {"source_commit": "2" * 40},
            {"architecture": "arm64"},
            {"version": "../1.2.3"},
            {"schema": "unknown"},
            {"files": self.records | {"extra.deb": {}}},
            {
                "files": self.records
                | {self.packages[0]: {"sha256": "a" * 64, "size": 6}}
            },
        ):
            self.manifest.write_text(json.dumps(self.data | change))
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                self.bundle()
        self.manifest.write_text('{"files":{},"files":{}}')
        with self.assertRaises(ValueError):
            self.bundle()

    def test_altered_or_redirected_file(self):
        package = self.folder / self.packages[0]
        old = self.folder / "unchanged"
        package.rename(old)
        with self.assertRaises(ValueError):
            self.bundle()
        package.symlink_to(old.name)
        with self.assertRaises(ValueError):
            self.bundle()
        package.unlink()
        package.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            self.bundle()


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
        from qualification.provider_driver import role_modules

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        harness = root / "qualification"
        (harness / "suites").mkdir(mode=0o700, parents=True)
        library = root / "work/usr/lib/lanrith/lanrith/runtime/radius"
        library.mkdir(parents=True)
        modules = (
            harness / "suites/roles.py",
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

        from qualification.suites.provider_router import Evidence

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
        from qualification.suites import service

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
        from qualification.suites import service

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


class SummaryTests(unittest.TestCase):
    def test_failure_summary_retains_only_counts(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "test.log"
            path.write_text(
                "Error: example-private-detail\n"
                "TEST invalid item\n"
                "other example-private-detail\n"
                "ERROR start\n"
            )
            report = failure_counts(path)
            self.assertEqual(report, {"error": 2, "invalid": 1})
            self.assertNotIn("example-private-detail", json.dumps(report))

    def test_failure_summary_bounds_input(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "long.log"
            path.write_bytes(b"error\n" + b"." * 64_000 + b"failed\n")
            self.assertEqual(failure_counts(path), {"failed": 1})


class FailureTests(unittest.TestCase):
    def test_nested_failure_never_formats_arguments_or_tracebacks(self):
        from qualification.diagnostics import summary

        def run(depth):
            if depth:
                return run(depth - 1)
            raise AssertionError("private-detail", {"credential": "canary"})

        try:
            run(15)
        except AssertionError as error:
            result = summary(error)
        self.assertEqual(result["failure"], "assertion")
        self.assertEqual(len(result["locations"]), 8)
        for name, line in result["locations"]:
            self.assertEqual(name, Path(__file__).stem)
            self.assertIsInstance(line, int)
        for private in ("private-detail", "credential", "canary", str(Path.cwd())):
            self.assertNotIn(private, json.dumps(result))

    def test_command_failure_suppresses_process_data(self):
        import subprocess

        from qualification.diagnostics import summary

        error = subprocess.CalledProcessError(
            1, ["private-argument"], output="private-output", stderr="private-error"
        )
        self.assertEqual(summary(error), {"failure": "child_failed", "locations": []})

    def test_provider_failure_exits_without_printing_private_data(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout

        from qualification.diagnostics import checked_main

        def incomplete():
            raise AssertionError({"private": "sensitive"})

        out, err = io.StringIO(), io.StringIO()
        with (
            redirect_stdout(out),
            redirect_stderr(err),
            self.assertRaises(SystemExit) as stop,
        ):
            checked_main(incomplete)
        self.assertEqual(stop.exception.code, 1)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(json.loads(out.getvalue())["failure"], "assertion")
        self.assertNotIn("sensitive", out.getvalue())
        self.assertNotIn("private", out.getvalue())

    def test_worker_failure_cannot_pass_or_print_private_input(self):
        import io
        import threading
        from contextlib import redirect_stderr, redirect_stdout

        from qualification.diagnostics import watch_threads

        def sample():
            raise PermissionError("private observation")

        previous = threading.excepthook
        out, err = io.StringIO(), io.StringIO()
        with (
            redirect_stdout(out),
            redirect_stderr(err),
            self.assertRaises(AssertionError),
            watch_threads(),
        ):
            job = threading.Thread(target=sample, name="private name")
            job.start()
            job.join(2)
            self.assertFalse(job.is_alive())

        self.assertIs(threading.excepthook, previous)
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("private", out.getvalue())
        self.assertEqual(json.loads(out.getvalue())["failure"], "system")


class EntryTests(unittest.TestCase):
    def test_guest_entry_points(self):
        from qualification import guest

        self.assertEqual(set(vm.SUITES), {"selfcheck", *guest.SUITES})
        self.assertEqual(len(guest.SUITES), 17)
        self.assertEqual(len(set(guest.SUITES.values())), len(guest.SUITES))
        for name in guest.SUITES:
            with self.subTest(suite=name):
                self.assertTrue(callable(guest.scenario(name)))
        with self.assertRaises(KeyError):
            guest.scenario("unknown")

    def test_guest_excludes_host_tools(self):
        from qualification import guest

        paths = guest.guest_modules()
        by_name = {p.stem for p in paths}
        self.assertTrue({m for m, _ in guest.SUITES.values()} <= by_name)
        self.assertTrue({"diagnostics", "network", "roles", "oracle"} <= by_name)
        self.assertFalse(any(p.stem.startswith("test_") for p in paths))
        self.assertFalse(
            {"vm", "containers", "providers", "netlink", "performance", "acceptance"}
            & by_name
        )
        self.assertTrue(all(p.is_file() and not p.is_symlink() for p in paths))

    def test_guest_loads_in_isolation(self):
        import shutil
        import subprocess
        import sys

        from qualification import guest

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            package = root / "qualification"
            (package / "suites").mkdir(parents=True)
            shutil.copyfile(guest.__file__, root / "init")
            for source in guest.guest_modules():
                shutil.copyfile(
                    source, package / source.relative_to(Path(guest.__file__).parent)
                )

            # Load only what the guest sees, without site packages or PYTHONPATH.
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    """
import runpy, sys
sys.path.insert(0, ".")
init = runpy.run_path("init")
for name in init["SUITES"]:
    if not callable(init["scenario"](name)):
        raise RuntimeError(name)
""",
                ],
                cwd=root,
                check=True,
            )

    def test_hosted_stages_only_the_executable(self):
        from qualification.netlink import executable

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "test"
            path.write_bytes(b"data")
            path.chmod(0o700)
            with executable(path, False) as local:
                self.assertEqual(local, path)
            with executable(path, True) as staged:
                copy = Path(staged)
                self.assertEqual(list(copy.parent.iterdir()), [copy])
                self.assertEqual(copy.read_bytes(), path.read_bytes())
                self.assertEqual(copy.stat().st_mode & 0o777, 0o555)
                self.assertEqual(copy.parent.stat().st_mode & 0o777, 0o711)
            self.assertFalse(copy.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
