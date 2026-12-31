"""Compile before entering a private mount, PID, user and network namespace."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

PROBE = """set -eu
mount -t sysfs sysfs /sys
test "$(ls /sys/class/net)" = lo
nft add table inet lanrith
if [ "$2" = isolated_publication ]; then
    ip link add lan0 type dummy
    ip link add lan1 type dummy
    nft add chain inet lanrith r3_fallback
fi
nft -f -
exec env RPA_DISPOSABLE_NET=1 "$1" "$2" --ignored --nocapture
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanrith", type=Path)
    args = parser.parse_args()
    rule = "add set inet lanrith r3_a_gate { type mark; flags timeout; size 1; }\n"
    test = "isolated_netlink"
    kind = ["--lib"]
    if args.lanrith:
        sys.path.insert(0, str(args.lanrith.absolute()))
        from lanrith.compiler.firewall.additive import extension

        rule = extension(["lan0", "lan1"])
        kind = ["--test", "installation"]
        test = "isolated_publication"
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
    run = subprocess.run(
        [
            "unshare",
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
        check=True,
    )
    print(run.stdout, end="")
    if "1 passed;" not in run.stdout:
        raise RuntimeError("Kernel test did not run")


if __name__ == "__main__":
    main()
