"""Share the provider edit timeline, process control and isolated root setup."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

VIEW = {
    "id": "view",
    "direction": "to_device",
    "peer": {"network": "lan1"},
    "protocol": "tcp",
    "ports": [443],
    "reason": "isolated test",
}
EXTRA = VIEW | {"id": "extra", "ports": [444]}
MONITOR = {
    "id": "unrelated",
    "direction": "from_device",
    "peer": {"network": "lan0"},
    "protocol": "udp",
    "ports": [9000],
    "reason": "independent control",
}


def policy(*rules, schema=3):
    return json.dumps({"schema_version": schema, "rules": rules}, separators=(",", ":"))


CHANGES = {
    "restore_policy": policy(VIEW),
    "two": policy(VIEW, EXTRA),
    "unresolved": policy(VIEW, EXTRA | {"peer": {"network": "unknown"}}),
    "no_attribute": None,
    "empty_rules": policy(),
    "bad_json": "{",
    "old_schema": policy(VIEW, schema=2),
    "bad_sibling": policy(VIEW, EXTRA | {"ports": [0]}),
}
STEPS = (
    "add",
    "rename",
    "disable",
    "enable",
    "remove",
    "restore",
    "duplicate",
    "unique",
    "two",
    "unresolved",
    "two",
    "no_attribute",
    "restore_policy",
    "empty_rules",
    "restore_policy",
    "bad_json",
    "restore_policy",
    "old_schema",
    "restore_policy",
    "bad_sibling",
    "restore_policy",
    "recreate_user",
    "restore",
    "delete",
    "recreate_group",
    "add",
    "empty_scope",
)


ROOT = Path(__file__).resolve().parents[1]


def add_router_options(parser):
    parser.add_argument("--lanrith", type=Path, default=ROOT.parent / "lanrith-rust")
    parser.add_argument("--base", type=Path)
    parser.add_argument("--base-sha256")
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")


def fixtures(work, options):
    with options.base.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != options.base_sha256:
            raise RuntimeError("Base image mismatch")
    hashes = {}
    for component in (
        "reader",
        "collector",
        "helper",
        "status",
        "profile",
        "recover",
        "check",
    ):
        name = "router-policy-" + component
        with (options.binaries / name).open("rb") as program:
            hashes[name] = hashlib.file_digest(program, "sha256").hexdigest()
    print(
        json.dumps(
            {
                "test": "T03",
                "binaries": hashes,
                "base": options.base_sha256,
                "production_approved": False,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    subprocess.run(
        [
            sys.executable,
            ROOT / "qualification/fixtures.py",
            "--lanrith",
            options.lanrith,
            "--output",
            work / "fixtures",
        ],
        check=True,
    )


def routed(work, options, edit, *, prefix=(), env=None):
    args = [
        *prefix,
        "unshare",
        "--mount",
        "--pid",
        "--fork",
        "--kill-child",
        "--uts",
        "--mount-proc",
        sys.executable,
        Path(__file__).resolve(),
        "--base",
        options.base,
        "--base-sha256",
        options.base_sha256,
        "--work",
        work,
        "--fixture",
        work / "fixtures",
        "--binaries",
        options.binaries,
    ]
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    ) as router:
        position = 0
        try:
            for line in router.stdout:
                if not line.startswith("POLICY_FIXTURE_STEP "):
                    print(line.rstrip(), flush=True)
                    continue
                step = line.strip().split()[-1]
                if position >= len(STEPS) or step != STEPS[position]:
                    raise RuntimeError("Unexpected test action")
                edit(step)
                position += 1
                print("done", file=router.stdin, flush=True)
        finally:
            router.stdin.close()
        if router.wait(timeout=30) or position != len(STEPS):
            raise RuntimeError("Incomplete routed provider fixture")


def isolate(suite):
    if os.geteuid() == 0:
        raise RuntimeError("A rootless account is required")
    # The executable child sees its own user, mount, PID, network and UTS
    # namespaces. Fail if subordinate mappings cannot be established.
    program = """set -eu
mount -t sysfs sysfs /sys
test "$(ls /sys/class/net)" = lo
ip link set lo up
"""
    if suite == "samba":
        program += """
for directory in /run/samba /var/log/samba /var/lib/samba /var/cache/samba; do
    mount -t tmpfs tmpfs "$directory"
done
"""
    os.execvpe(
        "unshare",
        [
            "unshare",
            "--user",
            "--map-auto",
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--uts",
            "/bin/sh",
            "-c",
            program + 'exec "$@"',
            "test",
            sys.executable,
            *sys.argv,
        ],
        os.environ
        | {
            "POLICY_OUTER_NETWORK": os.readlink("/proc/self/ns/net"),
            "POLICY_ISOLATED_TEST": "yes",
        },
    )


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
    (harness / "suites").chmod(0o711)
    (harness / "suites/roles.py").chmod(0o644)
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
    from guest import guest_modules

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
        harness = root / "qualification"
        (harness / "suites").mkdir(parents=True)
        for module in guest_modules():
            shutil.copyfile(
                module, harness / module.relative_to(ROOT / "qualification")
            )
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
            "qualification.suites.provider_router",
        )


if __name__ == "__main__":
    from diagnostics import checked_main

    checked_main(main)
