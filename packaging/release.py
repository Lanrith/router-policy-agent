#!/usr/bin/env python3
"""Produce inert, source-bound Debian packages for the attested release job."""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from cargo_inventory import TOOLCHAIN, command, digest, inventory, json_file, sbom

PACKAGES = {
    "router-policy-helper": [
        "router-policy-helper",
        "router-policy-check",
        "router-policy-status",
        "router-policy-recover",
        "router-policy-profile",
    ],
    "router-policy-reader": ["router-policy-reader"],
    "router-policy-collector": ["router-policy-collector"],
}
AUDIT = "0.23.0"


def scan(count):
    if command("cargo", "audit", "--version").split()[-1] != AUDIT:
        raise ValueError("Unexpected cargo-audit")
    report = json.loads(command("cargo", "audit", "--json", "--deny", "warnings"))
    db = report["database"]
    updated = datetime.datetime.fromisoformat(db["last-updated"])
    now = datetime.datetime.now(datetime.UTC)
    if (
        report["lockfile"]["dependency-count"] != count + 5
        or report["settings"]["ignore"]
        or report["warnings"]
        or report["vulnerabilities"] != {"count": 0, "found": False, "list": []}
        or not re.fullmatch("[0-9a-f]{40}", db["last-commit"])
        or not 0 <= (now - updated).total_seconds() <= 7 * 86400
    ):
        raise ValueError("Advisory database or scan is stale, incomplete or unresolved")
    return {
        "scanner": "cargo-audit",
        "version": AUDIT,
        "assessed_at": now.isoformat(),
        "report": report,
    }


def build_packages(dest, target, env, evidence):
    version = evidence["version"]
    for package, names in PACKAGES.items():
        with tempfile.TemporaryDirectory(prefix="policy-deb-") as work:
            root = Path(work)
            control = root / "DEBIAN"
            commands = root / "usr/bin"
            doc = root / "usr/share/doc" / package
            for directory in (control, commands, doc):
                directory.mkdir(parents=True)
            for name in names:
                binary = commands / name
                shutil.copyfile(target / name, binary)
                binary.chmod(0o755)
                if (
                    digest(binary) != evidence["binary_sha256"][name]
                    or command(binary, "-version") != version
                ):
                    raise ValueError("Packaged binary or version changed")
            if package == "router-policy-helper":
                (commands / "router-policy-operator-status").symlink_to(
                    "router-policy-status"
                )
                marker = root / "usr/share/router-policy-agent/additive-v1"
                marker.parent.mkdir()
                marker.write_text("additive-v1\n")
            for source, name in [
                (Path("LICENSE"), "copyright"),
                (Path("Cargo.lock"), "Cargo.lock"),
                (dest / "THIRD-PARTY-NOTICES", "THIRD-PARTY-NOTICES"),
                (dest / "security.txt", "cargo.json"),
            ]:
                shutil.copyfile(source, doc / name)
            (control / "control").write_text(
                f"Package: {package}\nVersion: {version}\nArchitecture: amd64\n"
                "Section: net\nPriority: optional\nMaintainer: Lanrith <maintainers@lanrith.org>\n"
                "Depends: libc6 (>= 2.39), libgcc-s1\n"
                "Description: Lanrith bounded router policy component\n"
            )
            command(
                "dpkg-deb",
                "--build",
                "--root-owner-group",
                root,
                dest / f"{package}_{version}_amd64.deb",
                env=env,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", args.version
    ):
        raise ValueError("Invalid component version")
    source = command("git", "rev-parse", "HEAD")
    if not re.fullmatch("[0-9a-f]{40}", source) or command(
        "git", "status", "--porcelain", "--untracked-files=all"
    ):
        raise ValueError("An immutable clean Git checkout is required")
    compiler = command("rustc", "-vV")
    if (
        f"release: {TOOLCHAIN}" not in compiler.splitlines()
        or "host: x86_64-unknown-linux-gnu" not in compiler.splitlines()
    ):
        raise ValueError("Unexpected Rust compiler or platform")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ | {
        "SOURCE_DATE_EPOCH": command("git", "show", "-s", "--format=%ct", "HEAD"),
        "LANRITH_RELEASE_VERSION": args.version,
    }
    with (
        tempfile.TemporaryDirectory(dir=args.output.parent) as temporary,
        tempfile.TemporaryDirectory() as build,
    ):
        dest = Path(temporary)
        notices = dest / "THIRD-PARTY-NOTICES"
        records = inventory(notices)
        audit = scan(len(records))
        subprocess.run(
            [
                "cargo",
                "build",
                "--frozen",
                "--workspace",
                "--release",
                "--target-dir",
                build,
            ],
            check=True,
            env=env,
        )
        target = Path(build) / "release"
        hashes = {
            name: digest(target / name) for names in PACKAGES.values() for name in names
        }
        json_file(dest / "sbom.cdx.json", sbom(records, args.version, source, hashes))
        evidence = {
            "schema": "lanrith-policy-cargo-v1",
            "source_commit": source,
            "version": args.version,
            "toolchain": TOOLCHAIN,
            "compiler": compiler,
            "cargo_lock_sha256": digest(Path("Cargo.lock")),
            "binary_sha256": hashes,
            "notices_sha256": digest(notices),
            "sbom_sha256": digest(dest / "sbom.cdx.json"),
            "crates": records,
            "audit": audit,
        }
        json_file(dest / "security.txt", evidence)
        build_packages(dest, target, env, evidence)
        files = {
            path.name: {"sha256": digest(path), "size": path.stat().st_size}
            for path in dest.iterdir()
        }
        manifest = {
            "schema": "lanrith-component-v1",
            "version": args.version,
            "source_commit": source,
            "architecture": "amd64",
            "files": files,
        }
        json_file(dest / "component-release.json", manifest)
        if args.output.exists():
            raise ValueError("Refusing to replace an existing release")
        dest.rename(args.output)


if __name__ == "__main__":
    main()
