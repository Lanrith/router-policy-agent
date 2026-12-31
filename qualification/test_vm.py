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
