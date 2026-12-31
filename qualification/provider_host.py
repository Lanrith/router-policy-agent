"""Boot the isolated provider packet fixture in an ephemeral Debian root."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path


def execute(*args):
    subprocess.run(args, check=True)


def mounted(stack, *args):
    execute("mount", *args)
    stack.callback(execute, "umount", args[-1])


def role_modules(root):
    # The parent intentionally starts with umask 077. Only the guest
    # worker entry point and its installed journal module need to be
    # readable after dropping credentials. Keep other inputs private.
    harness = root / "qualification"
    harness.chmod(0o711)
    (harness / "roles.py").chmod(0o644)
    public = root / "work"
    for directory in ("usr", "lib", "lanrith"):
        public.chmod(0o711)
        public = public / directory
    for package in ("lanrith", "runtime", "radius"):
        public.chmod(0o755)
        public = public / package
    public.chmod(0o755)
    for filename in ("__init__.py", "journal.py"):
        (public / filename).chmod(0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    if (
        os.getpid() != 1
        or os.geteuid() != 0
        or os.environ.get("POLICY_ISOLATED_TEST") != "yes"
    ):
        raise SystemExit("Private PID, mount, network and user namespaces required")
    first = Path("/proc/self/uid_map").read_text().splitlines()[0].split()
    if first[0] != "0" or first[1] == "0" or first[2] != "1":
        raise SystemExit("Rootless user namespace required")
    if os.readlink("/proc/self/ns/net") == os.environ["POLICY_OUTER_NETWORK"]:
        raise SystemExit("Shared network refused")
    execute("mount", "-t", "sysfs", "sysfs", "/sys")
    if os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("Loopback only")
    with args.base.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != args.base_sha256:
            raise SystemExit("Unexpected base digest")
    with (
        tempfile.TemporaryDirectory(prefix="policy-provider-") as temp,
        ExitStack() as stack,
    ):
        root = Path(temp)
        execute("tar", "-xzf", args.base, "--numeric-owner", "-C", root)
        for folder, kind in [
            ("proc", "proc"),
            ("sys", "sysfs"),
            ("run", "tmpfs"),
            ("dev", "tmpfs"),
        ]:
            mounted(stack, "-t", kind, kind, root / folder)
        for device in ("null", "random", "urandom"):
            target = root / "dev" / device
            target.touch()
            mounted(stack, "--bind", Path("/dev") / device, target)
        (root / "qualification").mkdir()
        for module in Path(__file__).parent.glob("*.py"):
            shutil.copyfile(module, root / "qualification" / module.name)
        shutil.copytree(args.fixture, root / "work", dirs_exist_ok=True)
        role_modules(root)
        for name in (
            "reader",
            "collector",
            "helper",
            "check",
            "profile",
            "status",
            "recover",
        ):
            program = "router-policy-" + name
            target = root / "usr/bin" / program
            if target.is_symlink():
                raise RuntimeError("Unexpected command alias")
            shutil.copyfile(args.binaries / program, target)
            target.chmod(0o755)
        data = root / "run/provider"
        data.mkdir(mode=0o700)
        for name in ("ca.pem", "bind", "reader.json"):
            shutil.copyfile(args.work / name, data / name)
            (data / name).chmod(0o600)
        execute(
            "chroot",
            root,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "POLICY_ISOLATED_TEST=yes",
            "/usr/bin/python3",
            "-u",
            "-m",
            "qualification.provider_router",
        )


if __name__ == "__main__":
    from diagnostics import checked_main

    checked_main(main)
