"""Run the same packet experiment against each isolated directory fixture."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from provider_changes import STEPS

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
        ROOT / "qualification/provider_host.py",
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
