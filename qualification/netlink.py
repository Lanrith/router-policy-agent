"""Launch isolated kernel checks and an optional bounded CPU competitor."""

import argparse
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

MAX_SECONDS = 120


def compete():
    """Share one logical CPU while the parent holds its control pipe open."""
    started = time.process_time_ns()
    stop = time.monotonic() + MAX_SECONDS
    print("ready", flush=True)
    while not select.select([sys.stdin], [], [], 0)[0]:
        if time.monotonic() >= stop:
            raise RuntimeError("capacity test exceeded its contention window")
        sum(range(10_000))
    print(time.process_time_ns() - started, flush=True)


@contextmanager
def contended():
    """Change only the launching test process and its children."""
    available = os.sched_getaffinity(0)
    selected = {max(available)}
    os.sched_setaffinity(0, selected)
    try:
        with subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--compete"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as worker:
            try:
                if (
                    worker.stdout.readline().strip() != "ready"
                    or os.sched_getaffinity(worker.pid) != selected
                ):
                    raise RuntimeError("CPU competitor not ready")
                start = time.monotonic_ns()
                yield
            finally:
                worker.stdin.close()
                worker.wait(timeout=5)
            elapsed = time.monotonic_ns() - start
            cpu_ns = int(worker.stdout.readline())
            if worker.returncode or cpu_ns <= 0:
                raise RuntimeError("No concurrent CPU use observed")
            print(
                json.dumps(
                    {
                        "test": "T11",
                        "shared_cpus": 1,
                        "competitor_ns": cpu_ns,
                        "elapsed_ns": elapsed,
                    }
                )
            )
    finally:
        os.sched_setaffinity(0, available)


PROBE = """set -eu
mount -t sysfs sysfs /sys
test "$(ls /sys/class/net)" = lo
nft add table inet lanrith
if [ "$2" != isolated_netlink ]; then
    ip link add lan0 type dummy
    ip link add lan1 type dummy
    nft add chain inet lanrith r3_fallback
    nft 'add set inet lanrith owner_lease { type ipv4_addr; flags timeout; }'
fi
nft -f -
exec env RPA_DISPOSABLE_NET=1 "$1" "$2" --ignored --nocapture
"""


@contextmanager
def executable(binary, hosted):
    """The hosted user namespace has no access to the runner's private workspace."""
    if not hosted:
        yield binary
        return
    with tempfile.TemporaryDirectory(dir="/tmp") as stage:
        path = Path(stage) / "kernel-test"
        shutil.copyfile(binary, path)
        path.chmod(0o555)
        path.parent.chmod(0o711)
        yield str(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanrith", type=Path)
    parser.add_argument(
        "--hosted",
        action="store_true",
        help="use non-interactive sudo for only the namespace launcher on a disposable CI runner",
    )
    parser.add_argument("--capacity", action="store_true")
    parser.add_argument("--contention", action="store_true")
    args = parser.parse_args()
    if args.contention and not args.capacity:
        parser.error("contention requires the isolated capacity suite")
    if args.capacity and not args.lanrith:
        parser.error("capacity needs the paired Lanrith compiler")
    rule = "add set inet lanrith r3_a_gate { type mark; flags timeout; size 1; }\n"
    test = "isolated_netlink"
    kind = ["--lib"]
    if args.lanrith:
        sys.path.insert(0, str(args.lanrith.absolute()))
        from lanrith.compiler.firewall.additive import extension

        rule = extension(["lan0", "lan1"])
        kind = ["--test", "installation"]
        test = "isolated_publication"
        if args.capacity:
            kind = ["--release", "--test", "capacity"]
            test = "t11_isolated_capacity"
    result = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "linux",
            *kind,
            "--no-run",
            "--message-format=json",
        ],
        stdout=subprocess.PIPE,
        check=True,
        text=True,
    )
    (binary,) = [
        obj["executable"]
        for obj in map(json.loads, result.stdout.splitlines())
        if obj.get("executable")
    ]
    # Ubuntu's hosted runner can refuse an unprivileged UID mapping.
    # Build as the runner. Keep every namespace and the loopback check in
    # both paths. A failed setup must never fall back to the host network.
    launcher = ["sudo", "-n", "--", "/usr/bin/unshare"] if args.hosted else ["unshare"]
    with (
        executable(binary, args.hosted) as program,
        contended() if args.contention else nullcontext(),
    ):
        run = subprocess.run(
            [
                *launcher,
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--pid",
                "--fork",
                "--mount-proc",
                "/bin/sh",
                "-c",
                PROBE,
                "test",
                program,
                test,
            ],
            cwd="/" if args.hosted else None,
            input=rule,
            text=True,
            stdout=subprocess.PIPE,
            check=False,
        )
    print(run.stdout, end="")
    if run.returncode or "1 passed;" not in run.stdout:
        raise RuntimeError("Kernel test did not run")


if __name__ == "__main__":
    if sys.argv[1:] == ["--compete"]:
        compete()
    else:
        main()
