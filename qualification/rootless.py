"""Private local container storage for disposable offline qualification."""

import os
import subprocess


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
