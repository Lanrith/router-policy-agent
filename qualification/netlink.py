"""Compile before entering a private mount, PID, user and network namespace."""

import argparse
import json
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path

from contention import contended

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
    with contended() if args.contention else nullcontext():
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
                binary,
                test,
            ],
            input=rule,
            text=True,
            stdout=subprocess.PIPE,
            check=False,
        )
    print(run.stdout, end="")
    if run.returncode or "1 passed;" not in run.stdout:
        raise RuntimeError("Kernel test did not run")


if __name__ == "__main__":
    main()
