#!/usr/bin/python3
"""PID 1 for a disposable offline VM."""

import ctypes
import importlib
import os
import subprocess
import sys
from pathlib import Path

# Keep receipt names independent of where related scenarios share setup.
SUITES = {
    "owner": ("installed", "owner"),
    "kernel": ("kernel", "main"),
    "differential": ("differential", "main"),
    "retirement": ("protocols", "retirement"),
    "protocols": ("protocols", "main"),
    "service": ("service", "main"),
    "installed": ("installed", "main"),
    "rollback": ("faults", "rollback"),
    "directory": ("directory", "main"),
    "radius": ("radius", "main"),
    "radius_matrix": ("access", "radius_matrix"),
    "access": ("access", "main"),
    "translation": ("translation", "main"),
    "tunnel": ("translation", "tunnel"),
    "owner_tunnel": ("translation", "owner_tunnel"),
    "session_reuse": ("session_reuse", "main"),
    "faults": ("faults", "main"),
}


def guest_modules():
    """Files shared by the offline VM and the provider test root."""
    root = Path(__file__).resolve().parent
    return [root / "diagnostics.py", *sorted((root / "suites").glob("*.py"))]


def scenario(suite):
    module, entry = SUITES[suite]
    return getattr(importlib.import_module(f"qualification.suites.{module}"), entry)


def run(*args):
    subprocess.run(args, check=True)


def start():
    if os.getpid() != 1:
        raise SystemExit("The guest suite must be booted as PID 1")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    for target, kind in [
        ("proc", "proc"),
        ("sys", "sysfs"),
        ("dev", "devtmpfs"),
        ("run", "tmpfs"),
        ("tmp", "tmpfs"),
    ]:
        run("mount", "-t", kind, kind, "/" + target)
    run("ip", "link", "set", "lo", "up")
    if os.listdir("/sys/class/net") != ["lo"]:
        raise RuntimeError("Guest has external interfaces")
    for module in ["veth", "nf_tables", "nf_conntrack", "tun"]:
        run("modprobe", module)
    run("nft", "list", "ruleset")
    run("nft", "--version")
    run("freeradius", "-v")
    suite = Path("/suite").read_text()
    sys.path.insert(0, "/")
    if suite != "selfcheck":
        from qualification.diagnostics import watch_threads

        with watch_threads():
            result = scenario(suite)()
        if suite == "rollback":
            suite += "/" + result
    print("POLICY_VM_PASS " + suite, flush=True)


if __name__ == "__main__" and os.getpid() == 1:
    try:
        start()
    finally:
        if (error := sys.exception()) is not None:
            sys.path.insert(0, "/")
            from qualification.diagnostics import report

            report(error)
            print("POLICY_VM_FAIL", flush=True)
        os.sync()
        ctypes.CDLL(None).reboot(0x4321FEDC)
