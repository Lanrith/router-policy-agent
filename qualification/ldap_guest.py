"""Build a private OpenLDAP runtime from installed, system-owned lab tools.

The guest uses only the three programs, their dynamic libraries and the
three public schema files. No host slapd configuration or data is copied.
"""

import argparse
import os
import shutil
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUEST = "/work/openldap"


def trusted(path):
    path = path.resolve(strict=True)
    info = path.stat()
    if (
        not (path.is_relative_to("/usr") or path.is_relative_to("/etc"))
        or info.st_uid
        or not stat.S_ISREG(info.st_mode)
        or info.st_mode & 0o022
    ):
        raise ValueError("Expected a system-owned OpenLDAP installation")
    return path


def dependencies(binary):
    result = subprocess.check_output(
        ["/usr/bin/ldd", trusted(binary)],
        text=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    for row in result.splitlines():
        if "not found" in row:
            raise ValueError("Incomplete LDAP tool dependencies")
        for token in row.split():
            if token.startswith("/"):
                yield Path(token)


def stage(path):
    tools = path / "bin"
    runtime = path / "lib"
    for dest in (tools, runtime, path / "schema", path / "examples/ldap"):
        dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        ROOT / "examples/ldap/authentik.json", path / "examples/ldap/authentik.json"
    )
    schema = next(
        p
        for p in [Path("/etc/openldap/schema"), Path("/etc/ldap/schema")]
        if p.is_dir()
    )
    for name in ("core.schema", "cosine.schema", "inetorgperson.schema"):
        shutil.copyfile(trusted(schema / name), path / "schema" / name)
    binaries = {}
    for name in ("slapd", "ldapadd", "ldapmodify"):
        location = next(
            p / name
            for p in [Path("/usr/bin"), Path("/usr/sbin")]
            if (p / name).exists()
        )
        binaries[name] = trusted(location)
        wrapper = tools / name
        wrapper.write_text(
            "#!/usr/bin/bash\n"
            f"exec {GUEST}/lib/ld-linux-x86-64.so.2 --library-path {GUEST}/lib "
            f'--argv0 {name} {GUEST}/lib/{name} "$@"\n'
        )
        wrapper.chmod(0o755)
    descriptions = subprocess.run(
        [binaries["slapd"], "-VVV"], capture_output=True, text=True, check=True
    )
    if "mdb" not in (descriptions.stdout + descriptions.stderr).split():
        binaries["back_mdb.so"] = trusted(Path("/usr/lib/ldap/back_mdb.so"))
    for name, binary in binaries.items():
        for output, source in [
            (name, binary),
            *((p.name, trusted(p)) for p in dependencies(binary)),
        ]:
            if source.stat().st_size > 64 * 1024 * 1024:
                raise ValueError("Oversized LDAP runtime")
            target = runtime / output
            if not target.exists():
                shutil.copyfile(source, target)
                target.chmod(0o755)
            elif source.read_bytes() != target.read_bytes():
                raise ValueError("Conflicting runtime libraries")
    if (
        not (runtime / "ld-linux-x86-64.so.2").exists()
        or os.uname().machine != "x86_64"
    ):
        raise ValueError("This test requires an amd64 GNU/Linux runtime")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    stage(parser.parse_args().output)
