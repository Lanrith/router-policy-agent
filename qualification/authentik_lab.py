#!/usr/bin/env python3
"""Rootless, network-disabled Authentik T03 fixture and isolated router experiment."""

import argparse
import json
import os
import secrets
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from provider_changes import CHANGES, MONITOR, VIEW, policy
from provider_driver import add_router_options, fixtures, routed
from providers import ROOT, certificates, verify

# Pin Linux amd64 manifests, including the ephemeral database. Only the
# explicit prepare step is allowed to retrieve images from a registry.
IMAGES = {
    "server": "ghcr.io/goauthentik/server@sha256:184b68e5e0a4af71cdd29bcdf0a6a37d8a279688ecda4bd491b8778329c1b0fa",
    "ldap": "ghcr.io/goauthentik/ldap@sha256:9b751907c35c05663a91ad86f4a8cb428e43fe2b0b16989643423984d4c8c99a",
    "db": "docker.io/library/postgres@sha256:a21b89cba8b1d2fde2c32d6bf5b50d540ab370ac05e93dfc63ad36a8893341ae",
}
SEED = ROOT / "qualification/authentik_seed.py"


def record(**items):
    print(json.dumps(items, sort_keys=True), flush=True)


def wait_for(check, seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(1)
    raise RuntimeError("Fixture startup failed for " + label)


class Lab:
    def __init__(self, cache):
        verify(os.geteuid() != 0, "Use a rootless user account")
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        verify(
            cache.stat().st_uid == os.geteuid() and not cache.stat().st_mode & 0o077,
            "Private lab cache required",
        )
        for name in ("home", "run", "tmp"):
            (cache / name).mkdir(mode=0o700, exist_ok=True)
        auth = cache / "registry-auth.json"
        auth.write_text("{}")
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
            "--storage-driver=overlay",
            "--events-backend=file",
            "--cgroup-manager=cgroupfs",
        ]
        self.id = "test-policy-" + secrets.token_hex(8)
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
        # Never copy provider errors or container logs to a build record.
        verify(
            result.returncode == 0,
            ("provider operation failed", args[0], result.returncode),
        )
        return result.stdout

    def images(self, prepare):
        for name, image in IMAGES.items():
            if prepare:
                self.run("pull", "--arch=amd64", image, timeout=600)
            digest = (
                self.run("image", "inspect", image, "--format", "{{.Digest}}")
                .decode()
                .strip()
            )
            verify(image.endswith("@" + digest), "Unexpected provider image")
            record(component=name, manifest=image)

    def name(self, role):
        return self.id + "-" + role

    @contextmanager
    def node(self, work, role, port=0):
        image = IMAGES["server" if role == "worker" else role]
        network = "none" if role == "db" else "container:" + self.name("db")
        options = [
            "--network=" + network,
            "--name",
            self.name(role),
            "--env-file",
            work / (("server" if role == "worker" else role) + ".env"),
        ]
        if role != "db":
            options.append("--cap-drop=all")
        if port:
            options += ["-e", f"AUTHENTIK_LISTEN__METRICS=127.0.0.1:{port}"]
        if role == "worker":
            options += ["-e", "AUTHENTIK_LISTEN__HTTP=127.0.0.1:9001"]
        cmd = [role] if role in ("worker", "server") else []
        ident = (
            self.run(
                "run",
                "--rm",
                "--pull=never",
                "--security-opt=no-new-privileges",
                "--log-driver=none",
                *options,
                "-d",
                image,
                *cmd,
            )
            .decode()
            .strip()
        )
        try:
            yield
        finally:
            self.run("stop", "--ignore", "--time=8", ident)

    def copy(self, name, data):
        verify(
            name
            in {
                "inputs",
                "seed.py",
                "reader",
                "reader.json",
                "bind",
                "ca.pem",
                "rotate",
            },
            "Unexpected fixture data",
        )
        mode = "700" if name == "reader" else "600"
        self.run(
            "exec",
            "-i",
            self.name("server"),
            "sh",
            "-ec",
            f"umask 077; cat > /tmp/{name}; chmod {mode} /tmp/{name}",
            data=data,
        )

    def manage(self, operation):
        return [
            "exec",
            "-i",
            "-e",
            "POLICY_ISOLATED_TEST=yes",
            "-e",
            "POLICY_ACTION=" + operation,
            self.name("server"),
            "ak",
            "shell",
            "-c",
            'exec(open("/tmp/seed.py").read())',
        ]

    def ready(self):
        state = self.process(
            "exec",
            self.name("db"),
            "psql",
            "-U",
            "fixture",
            "-d",
            "authentik",
            "-qt",
            "-c",
            "select slug from authentik_flows_flow;",
        )
        return all(
            flow in state.stdout.split()
            for flow in (b"default-authentication-flow", b"default-invalidation-flow")
        )

    def running(self):
        state = self.process(
            "exec",
            self.name("server"),
            "python",
            "-c",
            'import socket; assert socket.if_nameindex()==[(1,"lo")]; socket.create_connection(("127.0.0.1",6636),1).close()',
        )
        return state.returncode == 0

    @contextmanager
    def deploy(self, work, reader):
        secret = secrets.token_urlsafe(36)
        (work / "db.env").write_text(
            f"POSTGRES_USER=fixture\nPOSTGRES_DB=authentik\nPOSTGRES_PASSWORD={secret}\n"
        )
        (
            work / "server.env"
        ).write_text(f"""AUTHENTIK_SECRET_KEY={secrets.token_urlsafe(48)}
AUTHENTIK_POSTGRESQL__HOST=127.0.0.1
AUTHENTIK_POSTGRESQL__USER=fixture
AUTHENTIK_POSTGRESQL__PASSWORD={secret}
AUTHENTIK_POSTGRESQL__NAME=authentik
AUTHENTIK_ERROR_REPORTING__ENABLED=false
AUTHENTIK_DISABLE_UPDATE_CHECK=true
AUTHENTIK_DISABLE_STARTUP_ANALYTICS=true
AUTHENTIK_LOG_LEVEL=warning
AUTHENTIK_WEB__WORKERS=1
AUTHENTIK_WORKER__PROCESSES=1
""")
        certificates(work)
        with ExitStack() as stack:
            stack.enter_context(self.node(work, "db"))
            wait_for(
                lambda: (
                    self.process(
                        "exec",
                        self.name("db"),
                        "pg_isready",
                        "-q",
                        "-U",
                        "fixture",
                        "-d",
                        "authentik",
                    ).returncode
                    == 0
                ),
                60,
                "PostgreSQL",
            )
            stack.enter_context(self.node(work, "server"))
            stack.enter_context(self.node(work, "worker", 9301))
            wait_for(self.ready, 480, "Authenticator flows")
            password = secrets.token_urlsafe(36)
            (work / "bind").write_text(password)
            data = {
                "password": password,
                "policy": policy(VIEW),
                "monitor": policy(MONITOR),
                "changes": CHANGES,
                "certificate": (work / "server.pem").read_text(),
                "key": (work / "server.key").read_text(),
            }
            self.copy("inputs", json.dumps(data).encode())
            self.copy("seed.py", SEED.read_bytes())
            self.copy("reader", reader.read_bytes())
            self.copy("bind", password.encode())
            self.copy("ca.pem", (work / "ca.pem").read_bytes())
            verify(b"ACK created" in self.run(*self.manage("create")), "Provisioning")
            (work / "ldap.env").write_bytes(
                self.run("exec", self.name("server"), "cat", "/tmp/outpost")
            )
            stack.enter_context(self.node(work, "ldap", 9302))
            wait_for(self.running, 45, "LDAP outpost")
            yield

    def check(self, config, refusal=None):
        self.copy("reader.json", json.dumps(config).encode())
        result = self.process(
            "exec",
            self.name("server"),
            "/tmp/reader",
            "check",
            "/tmp/reader.json",
            "--ca",
            "/tmp/ca.pem",
            "--password-file",
            "/tmp/bind",
            timeout=20,
        )
        if refusal:
            verify(
                result.returncode != 0 and not result.stdout,
                "Unverified LDAP read accepted",
            )
            reason = json.loads(result.stderr)["reason"]
            verify(reason in refusal, ("Unexpected refusal", reason))
            record(
                rejected=reason,
                page_size=config["page_size"],
                transport=config["transport"],
            )
            return
        verify(result.returncode == 0, "Directory check failed")
        data = json.loads(result.stdout)
        wanted = {
            "complete": True,
            "devices": 2,
            "active_devices": 2,
            "invalid_groups": 0,
            "policy_groups": 3,
            "direct_policy_memberships": 2,
        }
        verify(
            all(data[k] == v for k, v in wanted.items()),
            "Unenrolled or nested member matched",
        )
        record(transport=config["transport"], verified=wanted)

    def verify(self, work):
        original = json.loads((ROOT / "examples/ldap/authentik.json").read_bytes())
        for transport, port in [("start_tls", 3389), ("ldaps", 6636)]:
            config = original | {
                "endpoint": f"127.0.0.1:{port}",
                "transport": transport,
                "timeout_ms": 4800,
                "replica_lag_ms": 0,
            }
            self.check(config)
            # The pinned outpost does not acknowledge the LDAP paging
            # control. Even an apparent final page must then fail closed.
            for size in (1, 500):
                self.check(
                    config | {"page_size": size},
                    {"directory_incomplete", "directory_capacity"},
                )
            self.check(
                config | {"server_name": "wrong.example.test"}, {"directory_tls"}
            )
        replacement = secrets.token_urlsafe(36).encode()
        self.copy("rotate", replacement)
        verify(
            b"ACK rotated" in self.run(*self.manage("rotate")), "Credential rotation"
        )
        self.check(config, {"directory_bind"})
        self.copy("bind", replacement)
        (work / "bind").write_bytes(replacement)
        self.check(config)
        (work / "reader.json").write_text(json.dumps(config))

    def router(self, work, options):
        data = self.run(
            "inspect",
            self.name("db"),
            "--format",
            "{{.HostConfig.NetworkMode}} {{.State.Pid}}",
        )
        network, pid = data.decode().split()
        verify(network == "none" and int(pid) > 1, "Private provider network required")
        commands = self.command + self.manage("edit")
        env = self.env | {
            "POLICY_ISOLATED_TEST": "yes",
            "POLICY_OUTER_NETWORK": os.readlink("/proc/self/ns/net"),
        }
        prefix = self.command + ["unshare", "nsenter", f"--net=/proc/{pid}/ns/net"]
        with subprocess.Popen(
            commands,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=self.env,
            stderr=subprocess.DEVNULL,
            text=True,
        ) as provider:
            try:

                def acknowledge(name):
                    for line in provider.stdout:
                        if line.startswith("ACK "):
                            verify(
                                line.strip() == "ACK " + name,
                                "Unexpected provider acknowledgment",
                            )
                            return
                    raise RuntimeError("Provider edit failed")

                acknowledge("ready")

                def edit(step):
                    print(step, file=provider.stdin, flush=True)
                    acknowledge(step)

                routed(work, options, edit, prefix=prefix, env=env)
            finally:
                provider.stdin.close()
            verify(provider.wait(timeout=30) == 0, "Provider controller")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["prepare", "run"])
    parser.add_argument("--cache", type=Path, required=True)
    add_router_options(parser)
    options = parser.parse_args()
    os.umask(0o077)
    lab = Lab(options.cache.resolve())
    lab.images(options.operation == "prepare")
    if options.operation == "prepare":
        return
    if not options.base or not options.base_sha256:
        parser.error("run requires --base and --base-sha256")
    reader = options.binaries / "router-policy-reader"
    with tempfile.TemporaryDirectory(prefix="policy-authentik-") as tmp:
        work = Path(tmp)
        fixtures(work, options)
        with lab.deploy(work, reader):
            lab.verify(work)
            lab.router(work, options)
    record(
        result="pass",
        provider="authentik",
        paged="unsupported",
        production_approved=False,
    )


if __name__ == "__main__":
    from diagnostics import checked_main

    checked_main(main)
