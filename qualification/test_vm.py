"""Check the VM isolation and evidence gates without launching an emulator."""

import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from qualification import vm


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
