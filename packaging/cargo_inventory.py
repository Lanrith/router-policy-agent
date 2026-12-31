"""Inventory and verify every package in Cargo.lock, including build and target dependencies."""

import hashlib
import json
import subprocess
import tarfile
import tomllib
from pathlib import Path
from urllib.parse import quote

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
WORKSPACE = {"policy", "evidence", "linux", "reconcile", "cli"}
TOOLCHAIN = "1.101.0"


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def command(*args, **kwargs):
    return subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
        text=True,
        **kwargs,
    ).stdout.strip()


def json_file(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def licensed_files(directory):
    result = []
    for path in sorted(directory.rglob("*")):
        if path.is_file() and path.name.upper().startswith(
            ("LICENSE", "LICENCE", "NOTICE", "COPYING", "COPYRIGHT", "AUTHORS")
        ):
            result.append(
                (str(path.relative_to(directory)), path.read_text(encoding="utf-8"))
            )
    return result


def verify_source(path, checksum):
    """Cargo normally trusts its extraction cache. Compare the actual sources too."""
    archive = path.parents[2] / "cache" / path.parent.name / (path.name + ".crate")
    if digest(archive) != checksum:
        raise ValueError(f"Wrong archive checksum for {path.name}")
    files = set()
    with tarfile.open(archive, mode="r|gz") as crate:
        for member in crate:
            if member.isdir():
                continue
            relative = Path(member.name).relative_to(path.name)
            if not member.isfile() or ".." in relative.parts or relative in files:
                raise ValueError("Invalid crate member")
            files.add(relative)
            source = path / relative
            if (
                source.is_symlink()
                or source.read_bytes() != crate.extractfile(member).read()
            ):
                raise ValueError(f"Modified crate source {member.name}")
    present = {p.relative_to(path) for p in path.rglob("*") if p.is_file()}
    if present - files - {Path(".cargo-ok")}:
        raise ValueError(f"Extra sources for {path.name}")


def inventory(output):
    lock = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    locked = {(p["name"], p["version"]): p for p in lock}
    metadata = json.loads(
        command("cargo", "metadata", "--locked", "--format-version", "1")
    )
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    if len(packages) != len(lock) or packages.keys() != locked.keys():
        raise ValueError("Incomplete dependency graph")
    if {p["name"] for p in packages.values() if not p["source"]} != WORKSPACE:
        raise ValueError("Unreviewed local dependency")
    records = []
    notices = [
        "Lanrith router policy agent\nIncludes the complete locked Cargo dependency inventory.\n"
    ]
    for key, package in sorted(packages.items()):
        name, version = key
        if not package["source"]:
            continue
        entry = locked[key]
        if (
            package["source"] != REGISTRY
            or entry["source"] != REGISTRY
            or not package["license"]
        ):
            raise ValueError(f"Unreviewed source or missing license for {name}")
        directory = Path(package["manifest_path"]).parent
        verify_source(directory, entry["checksum"])
        license_name = package["license"].replace("MIT/Apache-2.0", "MIT OR Apache-2.0")
        records.append(
            {
                "name": name,
                "version": version,
                "sha256": entry["checksum"],
                "license": license_name,
            }
        )
        notices.append(
            f"\n{name} {version}\n{license_name}\n{package['repository'] or ''}\n"
        )
        resources = licensed_files(directory)
        # This procedural macro shares the parent crate's license files.
        if name == "asn1-rs-impl" and not resources:
            (parent,) = (
                p
                for p in packages.values()
                if p["name"] == "asn1-rs" and p["repository"] == package["repository"]
            )
            resources = licensed_files(Path(parent["manifest_path"]).parent)
        if not resources:
            raise ValueError(f"No license or notices for {name}")
        for label, body in resources:
            notices.append(f"--- {label} ---\n{body}\n")
    output.write_text("\n".join(notices))
    return records


def sbom(records, version, source, binaries):
    """CycloneDX with an explicit conservative build-input inventory."""
    components = []
    for record in records:
        url = f"pkg:cargo/{record['name']}@{quote(record['version'], safe='')}"
        components.append(
            {
                "type": "library",
                "bom-ref": url,
                "purl": url,
                "name": record["name"],
                "version": record["version"],
                "hashes": [{"alg": "SHA-256", "content": record["sha256"]}],
                "licenses": [{"expression": record["license"]}],
            }
        )
    root = "router-policy-agent@" + source
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "router-policy-agent",
                "version": version,
                "bom-ref": root,
            },
            "properties": [
                {"name": "lanrith:source_commit", "value": source},
                {"name": "lanrith:rustc", "value": TOOLCHAIN},
            ],
        },
        "components": components
        + [
            {
                "type": "file",
                "name": name,
                "bom-ref": name,
                "hashes": [{"alg": "SHA-256", "content": sha}],
            }
            for name, sha in sorted(binaries.items())
        ],
        "dependencies": [
            {
                "ref": root,
                "dependsOn": [c["bom-ref"] for c in components] + sorted(binaries),
            }
        ],
    }
