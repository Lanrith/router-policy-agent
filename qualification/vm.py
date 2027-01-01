#!/usr/bin/env python3
"""Run the Rust component suites in a disposable Debian initramfs.

No host filesystem sharing, TAP, external network or device passthrough.
Only the cold-boot test uses a disk, an anonymous scratch file for /var/lib. The first boot constructs a reusable base initramfs. Test
sources, fixtures and binaries are overlaid afresh on every boot.
"""

import argparse
import gzip
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

if __package__:
    from .guest import SUITES as GUEST_SUITES
    from .guest import guest_modules
else:
    from guest import SUITES as GUEST_SUITES
    from guest import guest_modules

ROOT = Path(__file__).resolve().parents[1]
SUITES = ("selfcheck", *GUEST_SUITES)
TOOLS = {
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
}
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
    if str(path.parent) == "usr/lib/systemd/system" and (
        path.suffix in (".target", ".slice") or path.name.startswith("systemd-journald")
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
                "/kernel/fs/ext4/",
                "/kernel/fs/jbd2/",
                "/kernel/drivers/block/virtio_blk.",
                "/kernel/drivers/virtio/",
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
    for path in guest_modules():
        files[str(path.relative_to(ROOT))] = (stat.S_IFREG | 0o644, path.read_bytes())
    if args.suite in ("directory", "radius_matrix"):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            stage_ldap(root)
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


COLD_BOOTS = ("enforce", "inert", "restore")
STATE_BYTES = 48 * 1024 * 1024


@contextmanager
def history_volume(suite):
    """The process can pass only its own empty, unlinked regular file to QEMU."""
    if suite != "rollback":
        yield None
        return

    # The guest still mounts and synchronizes an ext4 volume across three
    # separate kernels. The backing bytes stay anonymous and never use a
    # workstation disk chosen by TMPDIR.
    with os.fdopen(os.memfd_create("policy-rollback"), "w+b") as image:
        fd = image.fileno()
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink or meta.st_size:
            raise ValueError("Expected an anonymous empty history volume")
        image.truncate(STATE_BYTES)
        subprocess.run(
            [
                "mke2fs",
                "-q",
                "-t",
                "ext4",
                "-L",
                "lr-test-state",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
                f"/proc/self/fd/{fd}",
            ],
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
            check=True,
        )
        yield fd


def boot(args, log, shift, phase, volume):
    work = args.work
    disk = []
    if phase:
        if args.suite != "rollback" or phase not in COLD_BOOTS or volume is None:
            raise ValueError("Unrecognized cold boot")
        disk = [
            "-drive",
            f"if=none,id=history,file=/proc/self/fd/{volume},format=raw",
            "-device",
            "virtio-blk-pci,drive=history,serial=lr-test-state",
        ]
    return subprocess.run(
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
            # While the guest waits for a disk flush, do not fast-forward
            # past its IPC and kernel deadlines during a host I/O wait.
            f"shift={shift},sleep=on" if phase else f"shift={shift},sleep=off",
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
            *disk,
            "-kernel",
            str(work / "vmlinuz"),
            "-initrd",
            str(work / "initrd"),
            "-append",
            "console=ttyS0 rdinit=/init panic=1 loglevel=4 nokaslr lanrith.policy_test=disposable"
            + (" lanrith.phase=" + phase if phase else ""),
        ],
        pass_fds=() if volume is None else (volume,),
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        timeout=1_950 if args.suite == "radius_matrix" else 480,
        check=False,
    )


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
    # Full service stacks and synchronous disk updates share one emulated
    # CPU. Record the test clock without changing any production deadlines.
    integrated = {
        "access",
        "directory",
        "radius_matrix",
        "service",
        "session_reuse",
        "rollback",
    }
    shift = 1 if args.suite in integrated else 2
    inputs["clock"] = (
        f"TCG instruction counting, {1 << shift} ns per instruction. Functional tests only."
    )
    if args.suite == "rollback":
        inputs["clock"] += " Idle sleep enabled for the temporary volume."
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
            *sorted((ROOT / "crates").rglob("Cargo.toml")),
        ]
    }
    phases = COLD_BOOTS if args.suite == "rollback" else ("",)
    if args.suite == "rollback":
        inputs["cold_boots"] = list(phases)
        inputs["history_bytes"] = STATE_BYTES
    prefix = work / args.suite
    prefix.with_suffix(".inputs.json").write_text(
        json.dumps(inputs, indent=2, sort_keys=True) + "\n"
    )
    console = prefix.with_suffix(".log")
    success = False
    with console.open("w+b") as log, history_volume(args.suite) as volume:
        os.fchmod(log.fileno(), 0o600)
        for phase in phases:
            start = log.tell()
            proc = boot(args, log, shift, phase, volume)
            log.seek(start)
            lines = log.read().decode(errors="replace").splitlines()
            tag = args.suite + ("/" + phase if phase else "")
            markers = [line for line in lines if line.startswith("POLICY_VM_")]
            success = proc.returncode == 0 and markers == ["POLICY_VM_PASS " + tag]
            if not success:
                break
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
        raise RuntimeError(
            f"Offline {args.suite} check failed. Review the private guest receipt."
        )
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


GUEST = "/work/openldap"


def trusted(path):
    path = path.resolve(strict=True)
    info = path.stat()
    if (
        not (path.is_relative_to("/usr") or path.is_relative_to("/etc"))
        or info.st_uid
        or not stat.S_ISREG(info.st_mode)
        or info.st_mode & 0o022
    ):
        raise ValueError("Expected a system-owned OpenLDAP installation")
    return path


def dependencies(binary):
    result = subprocess.check_output(
        ["/usr/bin/ldd", trusted(binary)],
        text=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    for row in result.splitlines():
        if "not found" in row:
            raise ValueError("Incomplete LDAP tool dependencies")
        for token in row.split():
            if token.startswith("/"):
                yield Path(token)


def stage_ldap(path):
    """Stage only system-owned LDAP tools, libraries and public schema files."""
    tools = path / "bin"
    runtime = path / "lib"
    for dest in (tools, runtime, path / "schema", path / "examples/ldap"):
        dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        ROOT / "examples/ldap/authentik.json", path / "examples/ldap/authentik.json"
    )
    schema = next(
        p
        for p in [Path("/etc/openldap/schema"), Path("/etc/ldap/schema")]
        if p.is_dir()
    )
    for name in ("core.schema", "cosine.schema", "inetorgperson.schema"):
        shutil.copyfile(trusted(schema / name), path / "schema" / name)
    binaries = {}
    for name in ("slapd", "ldapadd", "ldapmodify"):
        location = next(
            p / name
            for p in [Path("/usr/bin"), Path("/usr/sbin")]
            if (p / name).exists()
        )
        binaries[name] = trusted(location)
        wrapper = tools / name
        wrapper.write_text(
            "#!/usr/bin/bash\n"
            f"exec {GUEST}/lib/ld-linux-x86-64.so.2 --library-path {GUEST}/lib "
            f'--argv0 {name} {GUEST}/lib/{name} "$@"\n'
        )
        wrapper.chmod(0o755)
    descriptions = subprocess.run(
        [binaries["slapd"], "-VVV"], capture_output=True, text=True, check=True
    )
    if "mdb" not in (descriptions.stdout + descriptions.stderr).split():
        binaries["back_mdb.so"] = trusted(Path("/usr/lib/ldap/back_mdb.so"))
    for name, binary in binaries.items():
        for output, source in [
            (name, binary),
            *((p.name, trusted(p)) for p in dependencies(binary)),
        ]:
            if source.stat().st_size > 64 * 1024 * 1024:
                raise ValueError("Oversized LDAP runtime")
            target = runtime / output
            if not target.exists():
                shutil.copyfile(source, target)
                target.chmod(0o755)
            elif source.read_bytes() != target.read_bytes():
                raise ValueError("Conflicting runtime libraries")
    if (
        not (runtime / "ld-linux-x86-64.so.2").exists()
        or os.uname().machine != "x86_64"
    ):
        raise ValueError("This test requires an amd64 GNU/Linux runtime")


if __name__ == "__main__":
    main()
