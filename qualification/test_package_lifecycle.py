"""Local release data must be checked before entering the disposable container."""

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from qualification import package_lifecycle as lifecycle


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
