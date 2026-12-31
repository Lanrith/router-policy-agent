#!/usr/bin/env python3
"""Stage synthetic owner intent using the paired Lanrith compiler."""

import argparse
import shutil
import sys
from pathlib import Path


def radius(lanrith, output):
    sys.path.insert(0, str(lanrith.absolute()))
    from lanrith.build.assembly import _write_runtime_command
    from lanrith.compiler import render
    from lanrith.compiler.radius import native, radius
    from tests.support.radius.declarations import scoped

    secrets = {
        "radius_wired": "A" * 32,
        "radius_wireless": "B" * 32,
        "radius_upstream": "C" * 32,
    }
    owner = render.normalize(scoped())
    files = radius.render(owner)
    policy = radius.manifest(owner)
    files["etc/freeradius/3.0/clients.conf"] = native.clients_configuration(
        policy, secrets
    )
    files["etc/freeradius/3.0/proxy.conf"] = native.proxy_configuration(policy, secrets)
    for relative, body in files.items():
        path = output / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    library = output / "usr/lib/lanrith"
    target = library / "lanrith/runtime/radius"
    target.mkdir(parents=True, exist_ok=True)
    for path in (lanrith / "lanrith/runtime/radius").glob("*.py"):
        shutil.copyfile(path, target / path.name)
    _write_runtime_command(
        library / "radius-admission", "radius.admission", isolated=True
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanrith", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    radius(args.lanrith, args.output)
    from lanrith.compiler.firewall.additive import extension

    (args.output / "extension.nft").write_text(extension(["lan0", "lan1"]))
