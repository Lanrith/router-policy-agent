#!/usr/bin/env python3
"""Run the Rust component suites in a disposable Debian initramfs.

No host filesystem sharing, disk image, TAP, external network or device
passthrough. The first boot constructs a reusable base initramfs. Test
sources, fixtures and binaries are overlaid afresh on every boot.
"""

import argparse
import gzip
import hashlib
import json
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SUITES = (
    "selfcheck",
    "owner",
    "radius",
    "radius_matrix",
    "access",
    "directory",
    "kernel",
    "differential",
    "retirement",
    "protocols",
    "service",
    "installed",
    "translation",
    "tunnel",
    "owner_tunnel",
    "faults",
)
TOOLS = set(
    [
        "python3",
        "python3.13",
        "bash",
        "dash",
        "sh",
        "env",
        "mount",
        "umount",
        "ip",
        "nft",
        "nsenter",
        "sysctl",
        "systemctl",
        "systemd-sysusers",
        "systemd-tmpfiles",
        "systemd-tty-ask-password-agent",
        "journalctl",
        "systemd-cat",
        "systemd-creds",
        "systemd-id128",
        "systemd-escape",
        "chronyc",
        "chronyd",
        "unbound",
        "kea-dhcp4",
        "kea-lfc",
        "modprobe",
        "kmod",
        "tayga",
        "stdbuf",
        "conntrack",
        "ethtool",
        "ping",
        "ping6",
        "ss",
        "timeout",
        "sleep",
        "cat",
        "touch",
        "true",
        "false",
        "chmod",
        "chown",
        "mkdir",
        "runuser",
        "setpriv",
        "openssl",
        "freeradius",
        "radclient",
        "radtest",
        "radcrypt",
        "radattr",
        "radwho",
        "grep",
        "sed",
        "sort",
        "ls",
        "lsmod",
        "uname",
        "date",
        "id",
        "pwd",
        "readlink",
        "head",
        "tail",
        "cut",
        "tr",
        "logger",
        "flock",
    ]
)
FILES = {
    "lib",
    "lib64",
    "bin",
    "sbin",
    "usr/lib64",
    "etc/passwd",
    "etc/os-release",
    "usr/lib/os-release",
    "etc/login.defs",
    "usr/lib/systemd/systemd",
    "usr/lib/systemd/systemd-executor",
    "usr/lib/systemd/systemd-journald",
    "usr/lib/systemd/systemd-modules-load",
    "usr/lib/systemd/systemd-shutdown",
    "usr/lib/systemd/systemd-userdbd",
    "usr/lib/systemd/system/nftables.service",
    "usr/lib/systemd/system/kea-dhcp4-server.service",
    "usr/lib/sysusers.d/75-router-policy.conf",
    "etc/group",
    "etc/nsswitch.conf",
    "etc/protocols",
    "etc/services",
    "etc/hosts",
    "etc/host.conf",
    "usr/libexec/coreutils/libstdbuf.so",
    "etc/ssl/openssl.cnf",
    "usr/lib/lanrith/tayga-internal",
}
TREES = (
    "usr/lib/x86_64-linux-gnu/",
    "usr/lib/python3.13/",
    "usr/lib64/",
    "usr/lib/freeradius/",
    "usr/share/freeradius/",
    "etc/freeradius/3.0/",
    "etc/iproute2/",
    "usr/share/iproute2/",
    "usr/lib/ssl/",
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record(stream, number, path, mode, data=b"", uid=0, gid=0, major=0, minor=0):
    name = path.encode() + b"\0"
    fields = [number, mode, uid, gid, 1, 0, len(data), 0, 0, major, minor, len(name), 0]
    header = b"070701" + b"".join(f"{v:08x}".encode() for v in fields)
    stream.write(header + name + b"\0" * ((-len(header) - len(name)) % 4))
    stream.write(data + b"\0" * (-len(data) % 4))


def archive(target, entries):
    dirs = {"dev", "proc", "sys", "run", "tmp", "var", "work"}
    for name in entries:
        path = PurePosixPath(name)
        if (
            path.is_absolute()
            or ".." in path.parts
            or str(path) != name
            or name in {".", "TRAILER!!!", "dev/console"}
            or "\0" in name
        ):
            raise ValueError("Invalid guest path")
        dirs.update(str(p) for p in path.parents if str(p) != ".")
    with (
        target.open("wb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, compresslevel=1) as out,
    ):
        index = 1
        for name in sorted(dirs, key=lambda item: (item.count("/"), item)):
            if name not in entries:
                record(out, index, name, stat.S_IFDIR | 0o755)
                index += 1
        record(out, index, "dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
        for name, args in sorted(entries.items()):
            index += 1
            record(out, index, name, *args)
        record(out, index + 1, "TRAILER!!!", 0)


def selected(name):
    path = PurePosixPath(name)
    if str(path.parent) == "usr/lib/systemd/system":
        if path.suffix in (".target", ".slice") or path.name.startswith(
            "systemd-journald"
        ):
            return True
    if name.startswith("usr/lib/modules/"):
        return "/kernel/" not in name or any(
            node in name
            for node in (
                "/kernel/net/",
                "/kernel/crypto/",
                "/kernel/drivers/net/",
                "/kernel/lib/",
                "/kernel/drivers/char/",
                "/kernel/arch/x86/crypto/",
                "/kernel/fs/mbcache",
            )
        )
    return (
        name in FILES
        or name.startswith(TREES)
        or str(path.parent) in ("usr/bin", "usr/sbin")
        and path.name in TOOLS
    )


def base_files(source, directory):
    entries = {}
    kernels = []
    with tarfile.open(source) as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if name.startswith("boot/vmlinuz-") and member.isfile():
                kernels.append(name)
                (directory / "vmlinuz").write_bytes(tar.extractfile(member).read())
            if member.isdir() or not selected(name):
                continue
            if member.isfile() or member.islnk():
                entries[name] = (
                    stat.S_IFREG | member.mode,
                    tar.extractfile(member).read(),
                    member.uid,
                    member.gid,
                )
            elif member.issym():
                entries[name] = (
                    stat.S_IFLNK | 0o777,
                    member.linkname.encode(),
                    member.uid,
                    member.gid,
                )
    if len(kernels) != 1 or not {"usr/bin/python3", "usr/sbin/nft"} <= entries.keys():
        raise ValueError("Expected a single Debian kernel, Python and nftables")
    archive(directory / "base.cpio.gz", entries)


def prepare(args):
    directory = args.work
    directory.mkdir(parents=True, exist_ok=True)
    if digest(args.base) != args.base_sha256:
        raise ValueError("Unexpected base archive digest")
    cache = directory / "base.json"
    key = {"base_sha256": args.base_sha256, "builder": digest(Path(__file__))}
    images = ("vmlinuz", "base.cpio.gz")
    if (
        not cache.is_file()
        or not all((directory / n).is_file() for n in images)
        or json.loads(cache.read_bytes())
        != {**key, **{n: digest(directory / n) for n in images}}
    ):
        base_files(args.base, directory)
        cache.write_text(
            json.dumps(
                {**key, **{n: digest(directory / n) for n in images}}, sort_keys=True
            )
            + "\n"
        )
    return json.loads(cache.read_bytes())


def overlay(args):
    files = {
        "init": (stat.S_IFREG | 0o755, (ROOT / "qualification/guest.py").read_bytes()),
        "suite": (stat.S_IFREG | 0o644, args.suite.encode()),
    }
    for path in sorted((ROOT / "qualification").rglob("*.py")):
        files[str(path.relative_to(ROOT))] = (stat.S_IFREG | 0o644, path.read_bytes())
    if args.suite == "directory":
        import tempfile

        from ldap_guest import stage

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            stage(root)
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    files["work/openldap/" + str(path.relative_to(root))] = (
                        stat.S_IFREG | (path.stat().st_mode & 0o755),
                        path.read_bytes(),
                    )
    if args.fixtures:
        for path in sorted(args.fixtures.rglob("*")):
            if path.is_symlink():
                raise ValueError("No host symlinks in test overlay")
            if path.is_file():
                files["work/" + str(path.relative_to(args.fixtures))] = (
                    stat.S_IFREG | 0o755,
                    path.read_bytes(),
                )
    if args.binaries:
        for path in sorted(args.binaries.glob("router-policy-*")):
            if path.is_file() and path.suffix == "" and not path.is_symlink():
                files["usr/bin/" + path.name] = (
                    stat.S_IFREG | 0o755,
                    path.read_bytes(),
                )
    archive(args.work / "test.cpio.gz", files)
    with (args.work / "initrd").open("wb") as output:
        for filename in ["base.cpio.gz", "test.cpio.gz"]:
            with (args.work / filename).open("rb") as part:
                shutil.copyfileobj(part, output)
    return {path: hashlib.sha256(data).hexdigest() for path, (_, data) in files.items()}


def execute(args):
    work = args.work
    work.mkdir(parents=True, exist_ok=True)
    # Invalidate a prior successful receipt even if preparation or QEMU times out.
    (work / f"{args.suite}.result.json").write_text(
        json.dumps({"suite": args.suite, "result": "incomplete"}) + "\n"
    )
    inputs = prepare(args)
    inputs["files"] = overlay(args)
    inputs["suite"] = args.suite
    # The combined NAS suite runs two FreeRADIUS servers, Kea, DNS,
    # chronyd, four observers and both clients on a single emulated CPU.
    # Keep the external NAS budget and the agent's W and L unchanged.
    shift = 1 if args.suite in ("access", "directory", "radius_matrix") else 2
    inputs["clock"] = (
        f"TCG instruction counting, {1 << shift} ns per instruction. Functional tests only."
    )
    inputs["initrd_sha256"] = digest(work / "initrd")
    inputs["commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    inputs["sources"] = {
        str(p.relative_to(ROOT)): digest(p)
        for p in [
            ROOT / "Cargo.lock",
            ROOT / "Cargo.toml",
            ROOT / "rust-toolchain.toml",
            *sorted((ROOT / "crates").rglob("*.rs")),
        ]
    }
    prefix = work / args.suite
    prefix.with_suffix(".inputs.json").write_text(
        json.dumps(inputs, indent=2, sort_keys=True) + "\n"
    )
    console = prefix.with_suffix(".log")
    with console.open("wb") as log:
        proc = subprocess.run(
            [
                "qemu-system-x86_64",
                "-machine",
                "q35,accel=tcg",
                "-cpu",
                "max",
                "-smp",
                "1",
                "-m",
                "2048",
                "-icount",
                f"shift={shift},sleep=off",
                "-nodefaults",
                "-nic",
                "none",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-no-reboot",
                "-kernel",
                str(work / "vmlinuz"),
                "-initrd",
                str(work / "initrd"),
                "-append",
                "console=ttyS0 rdinit=/init panic=1 loglevel=4 nokaslr lanrith.policy_test=disposable",
            ],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=1_950 if args.suite == "radius_matrix" else 480,
            check=False,
        )
    lines = console.read_text(errors="replace").splitlines()
    success = (
        proc.returncode == 0
        and lines.count("POLICY_VM_PASS " + args.suite) == 1
        and "POLICY_VM_FAIL" not in lines
    )
    result = {
        "suite": args.suite,
        "result": "pass" if success else "fail",
        "console_sha256": digest(console),
        "inputs_sha256": digest(prefix.with_suffix(".inputs.json")),
    }
    prefix.with_suffix(".result.json").write_text(
        json.dumps(result, sort_keys=True) + "\n"
    )
    if not success:
        raise RuntimeError("\n".join(lines[-40:]))
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--suite", choices=SUITES, required=True)
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--binaries", type=Path)
    execute(parser.parse_args())


if __name__ == "__main__":
    main()
