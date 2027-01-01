#!/usr/bin/env python3
"""Stage synthetic owner intent using the paired Lanrith compiler."""

import argparse
import json
import shutil
import sys
from pathlib import Path


def matrix(value):
    scopes = value["identity"]["radius"]["admission"]["scopes"]
    for nas, kind in [("wired-switch", "wired"), ("wireless", "wifi")]:
        for number, options in enumerate(
            (
                {},
                {
                    "allow_nas_default": True,
                    "on_upstream_reject": "accept_local",
                    "default_placement": "nas",
                },
                {
                    "on_upstream_reject": "accept_local",
                    "default_placement": "network",
                    "default_network": "devices",
                },
                {
                    "placement": "fixed",
                    "expected_network": "devices",
                    "on_upstream_reject": "reject",
                },
                {
                    "placement": "fixed",
                    "expected_network": "devices",
                    "on_upstream_reject": "accept_local",
                },
                {"placement": "fixed"},
                {"placement": "fixed", "on_upstream_reject": "accept_local"},
            )
        ):
            name = f"{kind}-{number}"
            selector = {"port": 20 + number} if kind == "wired" else {"ssid": name}
            scopes[name] = {
                "nas": nas,
                "networks": ["devices", "home"],
                **selector,
                **options,
            }
    return value


def radius(lanrith, output, *, expanded=False):
    sys.path.insert(0, str(lanrith.absolute()))
    from lanrith.build.assembly import _write_runtime_command
    from lanrith.compiler import render
    from lanrith.compiler.radius import native, observation, radius
    from tests.support.radius.declarations import scoped

    secrets = {
        "radius_wired": "A" * 32,
        "radius_wireless": "B" * 32,
        "radius_upstream": "C" * 32,
    }
    owner = render.normalize(matrix(scoped()) if expanded else scoped())
    files = radius.render(owner)
    files["counter.nft"] = "\n".join(
        ["table inet lanrith {", *observation.counter(owner), "}", ""]
    )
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


def reuse_site(value):
    """Two exact IPv6 clients share a translated IPv4 service."""
    value["translation"].pop("nat46")
    home = "fd42:1234:5678:10::"
    rules = []
    for suffix in ("2", "3"):
        client = {"network": "home", "addresses": home + suffix}
        rules.append(
            {
                "action": "allow",
                "from": client,
                "to": "devices",
                "protocol": "udp",
                "ports": [9001],
            }
        )
    rules.append(
        {
            "action": "allow",
            "from": {"network": "home", "addresses": home + "3"},
            "to": {"network": "devices", "addresses": "192.168.22.2"},
            "protocol": "tcp",
            "ports": [443],
        }
    )
    value["access"]["rules"] = rules
    return value


def tunnel_site(translated, target):
    from lanrith.compiler import render
    from lanrith.compiler.translation import translation

    translated_files = render.render(translated)
    target.mkdir(parents=True, exist_ok=True)
    for name, source in {
        "disabled.nft": "etc/nftables.conf",
        "owner.nft": "usr/lib/lanrith-build/additive-shadow.nft",
        "extension.nft": "usr/share/lanrith/policy-v3.nft",
        "config.json": "etc/router-policy-agent/agent-v1.json",
        "evidence.json": "usr/share/lanrith/policy-evidence-v1.json",
    }.items():
        (target / name).write_text(translated_files[source])
    manifests = translation.manifests(render.normalize(translated))
    for component in manifests:
        assert component["text"] == translated_files[component["config"].lstrip("/")]
    (target / "translators.json").write_text(json.dumps(manifests))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanrith", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    radius(args.lanrith, args.output)
    radius(args.lanrith, args.output / "matrix", expanded=True)
    from lanrith.build.assembly import _write_runtime_command
    from lanrith.build.runtime_files import install_modules
    from lanrith.compiler import render
    from lanrith.compiler.firewall.additive import extension
    from lanrith.compiler.policy import additive_units
    from tests.support.policy.additive import preview, site, translated_site

    tunnel_site(translated_site(), args.output / "owner-tunnel")
    tunnel_site(reuse_site(translated_site()), args.output / "reuse")

    normal = render.normalize(site())
    installed = additive_units.render(
        normal, "enforce", normal["identity"]["directories"]["directory"]
    )
    for name, contents in installed.items():
        target = args.output / "installed" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents)
    library = args.output / "installed/usr/lib/lanrith"
    install_modules(
        library / "lanrith",
        (
            "runtime/policy/facts.py",
            "runtime/radius/journal.py",
            "runtime/policy/leases.py",
            "runtime/policy/paths.py",
            "runtime/translation/translation_runtime.py",
            "contracts/release/release.py",
            "runtime/policy/provider.py",
            "runtime/network/wan_runtime.py",
            "contracts/network/wan.py",
            "runtime/metrics/query.py",
            "runtime/dhcp/kea_observer.py",
        ),
    )
    _write_runtime_command(library / "policy-facts", "policy.facts", isolated=True)
    dropin = "etc/systemd/system/kea-dhcp4-server.service.d/"
    hardening = "30-lanrith-hardening.conf"
    target = args.output / "installed" / dropin
    target.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(
        args.lanrith / "mkosi/base/mkosi.extra" / dropin / hardening, target / hardening
    )
    for name, contents in render.render(site()).items():
        if name.startswith((dropin, "etc/kea/kea-dhcp4.conf")):
            target = args.output / "installed" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents)
        if name.startswith(
            (
                "etc/router-policy-agent/",
                "usr/share/lanrith/policy-",
                "usr/lib/systemd/system/router-policy-",
                "usr/lib/sysusers.d/85-lanrith-additive",
            )
        ) or name in ("etc/nftables.conf", "usr/lib/lanrith-build/additive-shadow.nft"):
            target = args.output / "site" / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_text(contents)

    config = args.output / "site/etc/router-policy-agent/agent-v1.json"
    (args.output / "site/review.json").write_text(
        json.dumps(preview(json.loads(config.read_bytes())))
    )
    program = extension(["lan0", "lan1"])
    (args.output / "extension.nft").write_text(program)
    # Reach the real capacity branch without filling the guest's global
    # connection table or changing a kernel limit. Keep the rest identical.
    limit = "ct count over 8192 return"
    if program.count(limit) != 1:
        raise ValueError("Missing shared fallback capacity limit")
    (args.output / "small-limit.nft").write_text(
        program.replace(limit, "ct count over 3 return")
    )

    (args.output / "access.nft").write_text(extension(["lan.1", "lan.22"]))
    (args.output / "nat.nft").write_text(extension(["lan0", "lan1", "lan2"]))

    relays = [
        {
            "kind": "nat64",
            "interface": "nat64",
            "prefix": "fd64::/96",
            "ipv4": "10.128.0.2",
            "ipv6": "fd00:1::2",
        },
        {
            "kind": "nat46",
            "interface": "nat46",
            "prefix": "fd46::/96",
            "ipv4": "10.129.0.2",
            "ipv6": "fd00:2::2",
        },
    ]
    (args.output / "tunnel.nft").write_text(extension(["lan0", "lan1"], relays))
    (args.output / "relays.json").write_text(json.dumps(relays))
