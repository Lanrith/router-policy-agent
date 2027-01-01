"""Manage private rootless test containers and exercise the Debian package lifecycle."""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path


def verify(condition, reason):
    if not condition:
        raise AssertionError(reason)


class Rootless:
    def __init__(self, cache, driver):
        verify(driver in ("overlay", "vfs"), "Unknown local storage driver")
        verify(os.geteuid() != 0, "Use a rootless user account")
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        verify(
            cache.stat().st_uid == os.geteuid() and not cache.stat().st_mode & 0o077,
            "Private lab cache required",
        )
        for name in ("home", "run", "tmp"):
            directory = cache / name
            directory.mkdir(mode=0o700, exist_ok=True)
            verify(
                not directory.is_symlink() and directory.stat().st_uid == os.geteuid(),
                "Unexpected cache directory",
            )
        auth = cache / "registry-auth.json"
        if not auth.exists():
            with auth.open("x") as stream:
                stream.write("{}")
        verify(
            not auth.is_symlink()
            and auth.is_file()
            and auth.stat().st_size == 2
            and auth.read_bytes() == b"{}",
            "Empty registry configuration required",
        )
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(cache / "home"),
            "XDG_RUNTIME_DIR": str(cache / "run"),
            "REGISTRY_AUTH_FILE": str(auth),
            "TMPDIR": str(cache / "tmp"),
            "LANG": "C.UTF-8",
        }
        self.command = [
            "podman",
            "--root=" + str(cache / "storage"),
            "--runroot=" + str(cache / "runtime"),
            "--storage-driver=" + driver,
            "--events-backend=file",
            "--cgroup-manager=cgroupfs",
        ]
        verify(
            self.run("info", "--format", "{{.Host.Security.Rootless}}").strip()
            == b"true",
            "Rootless only",
        )

    def process(self, *args, data=None, timeout=120):
        return subprocess.run(
            self.command + list(args),
            input=data,
            capture_output=True,
            env=self.env,
            timeout=timeout,
            check=False,
        )

    def run(self, *args, **kwargs):
        result = self.process(*args, **kwargs)
        # Only forward a bounded failure category, never container output.
        verify(
            result.returncode == 0,
            ("container operation failed", args[0], result.returncode),
        )
        return result.stdout


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("reader", "collector", "helper")
MAX_PACKAGE = 32 * 1024 * 1024
EXPECTED = b"clean install verified\nreinstall verified\npurge verified\n"

# Only a PID 1 in a rootless Podman container can run this script. Nothing is
# mounted from the checkout. The three packages and examples arrive over stdin.
TEST = r"""
test "$$" = 1
test -f /run/.containerenv
links=(/sys/class/net/*)
test "${#links[@]}" = 1 && test "${links[0]}" = /sys/class/net/lo || exit 1
mkdir /work
tar -x -C /work
cd /work
pkg=(router-policy-reader router-policy-helper router-policy-collector)
cmd=(reader collector helper check recover profile status)
test ! -e /usr/bin/router-policy-helper
test ! -e /etc/router-policy-agent
test ! -e /var/lib/router-policy-v3
test ! -e /etc/nftables.conf
function assert_disabled() {
    for program in "${cmd[@]}" operator-status; do
        test "$(router-policy-$program --version)" = "$1"
    done
    test "$(readlink /usr/bin/router-policy-operator-status)" = router-policy-status
    test -f /usr/share/router-policy-agent/additive-v1
    dpkg --audit > /work/audit
    test ! -s /work/audit
    for component in "${pkg[@]}"; do
        dpkg-query -W -f='${db:Status-Status}' "$component" |grep -qx installed
        timeout 4 "$component" serve
    done
    timeout 4 router-policy-collector reconcile
    router-policy-check config disabled.json |grep -q '"mode":"disabled"'
    router-policy-check policy camera.json |grep -q '"valid":true'
    router-policy-status health > /work/status
    grep -q '"configured_mode":"disabled"' /work/status
    grep -q '"readers":"disabled"' /work/status
    grep -q '"installation":"unverified"' /work/status
    router-policy-operator-status |cmp -s - /work/status
    test ! -e /var/lib/router-policy-v3/armed
    test ! -e /run/router-policy-helper
    test ! -e /run/router-policy-reconcile
}
dpkg --install ./*.deb >/dev/null
assert_disabled "$1"
test ! -e /etc/router-policy-agent
test ! -e /var/lib/router-policy-v3
echo 'clean install verified'
mkdir /etc/router-policy-agent /var/lib/router-policy-v3
cp disabled.json /etc/router-policy-agent/agent-v1.json
echo preserved > /var/lib/router-policy-v3/disabled
echo preserved > /etc/nftables.conf
sha256sum /etc/router-policy-agent/agent-v1.json /var/lib/router-policy-v3/disabled /etc/nftables.conf > preserved
dpkg --install ./*.deb >/dev/null
assert_disabled "$1"
sha256sum --check --strict --status preserved
echo 'reinstall verified'
dpkg --purge "${pkg[@]}" >/dev/null
test -z "$(find /usr/bin -name 'router-policy-*' -print -quit)"
test ! -e /usr/share/router-policy-agent/additive-v1
sha256sum --check --strict --status preserved
test ! -e /var/lib/router-policy-v3/armed
echo 'purge verified'
"""


def require(ok):
    if not ok:
        raise ValueError("invalid lifecycle input")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, bound):
    require(not path.is_symlink() and path.is_file())
    with path.open("rb") as stream:
        data = stream.read(bound + 1)
    require(0 < len(data) <= bound)
    return data


def unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def bundle(directory, commit):
    raw = read(directory / "component-release.json", 1024 * 1024)
    manifest = json.loads(raw, object_pairs_hook=unique)
    version = manifest["version"]
    require(
        manifest["schema"] == "lanrith-component-v1"
        and manifest["architecture"] == "amd64"
        and manifest["source_commit"] == commit
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
    )
    names = [f"router-policy-{component}_{version}_amd64.deb" for component in PACKAGES]
    require(
        set(manifest["files"])
        == set(names) | {"security.txt", "sbom.cdx.json", "THIRD-PARTY-NOTICES"}
    )
    data = io.BytesIO()
    with tarfile.open(mode="w", fileobj=data) as archive:
        for name in names + ["camera.json", "disabled.json"]:
            if name in names:
                payload = read(directory / name, MAX_PACKAGE)
                require(
                    manifest["files"][name]
                    == {"size": len(payload), "sha256": digest(payload)}
                )
            else:
                payload = read(ROOT / "examples/v3" / name, 16 * 1024)
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
    return version, digest(raw), data.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["prepare", "run"])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--lanrith", type=Path, required=True)
    parser.add_argument("--packages", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    inputs = read(args.lanrith / "build-inputs.json", 4 * 1024 * 1024)
    image = json.loads(inputs, object_pairs_hook=unique)["builder_base"]
    require(re.fullmatch(r"docker\.io/library/debian@sha256:[a-f0-9]{64}", image))
    lab = Rootless(args.cache.resolve(), "vfs")
    if args.operation == "prepare":
        lab.run("pull", "--arch=amd64", image, timeout=600)
    observed = lab.run(
        "image", "inspect", image, "--format", "{{.Architecture}} {{.Digest}}"
    )
    require(observed.decode().strip() == "amd64 " + image.split("@")[1])
    if args.operation == "prepare":
        print(json.dumps({"prepared": image}))
        return

    if not args.packages:
        parser.error("run requires --packages")
    commit = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    )
    version, release, payload = bundle(args.packages, commit)
    result = lab.run(
        "run",
        "--rm",
        "--interactive",
        "--pull=never",
        "--network=none",
        "--security-opt=no-new-privileges",
        "--cgroups=disabled",
        "--entrypoint=/bin/bash",
        image,
        "-eu",
        "-c",
        TEST,
        "lifecycle",
        version,
        data=payload,
    )
    require(result == EXPECTED)
    print(
        json.dumps(
            {
                "test": "T08",
                "result": "pass",
                "stages": ["install", "reinstall", "purge"],
                "base": image,
                "agent": commit,
                "release_sha256": release,
                "input_sha256": digest(payload),
                "production_approved": False,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    from diagnostics import checked_main

    checked_main(main)
