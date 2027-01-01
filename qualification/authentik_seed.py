"""Manage only the one-use LDAP test site inside the private provider container."""

import json
import os
import socket
import sys
from pathlib import Path

if os.environ.get("POLICY_ISOLATED_TEST") != "yes" or socket.if_nameindex() != [
    (1, "lo")
]:
    raise RuntimeError("Private loopback only")

from authentik.core.models import Application, Group, User
from authentik.crypto.models import CertificateKeyPair
from authentik.flows.models import Flow
from authentik.outposts.models import Outpost, OutpostType
from authentik.policies.models import PolicyBinding
from authentik.providers.ldap.models import LDAPProvider
from authentik.stages.password.models import PasswordDevice
from django.db import transaction


def create():
    data = json.loads(Path("/tmp/inputs").read_bytes())
    reader = User.objects.create(
        username="policy-reader", name="Lab directory observer"
    )
    PasswordDevice.set_password(reader, data["password"])
    devices = []
    for i in (2, 3):
        device = User.objects.create(
            username=f"device{i}",
            name="Lab device",
            attributes={
                "lanrithEnrollment": "mab",
                "macAddress": f"02:00:00:00:00:0{i}",
            },
        )
        devices.append(device)
    human = User.objects.create(username="human", name="User without enrollment")
    camera = Group.objects.create(
        name="camera",
        attributes={"lanrithPolicy": data["policy"]},
    )
    camera.users.add(devices[0], human)
    spare = Group.objects.create(
        name="spare",
        attributes={"lanrithPolicy": data["monitor"]},
    )
    spare.users.add(devices[1])
    parent = Group.objects.create(name="nested", attributes=camera.attributes)
    camera.parents.add(parent)
    cert = CertificateKeyPair.objects.create(
        name="test", certificate_data=data["certificate"], key_data=data["key"]
    )
    provider = LDAPProvider.objects.create(
        name="directory",
        base_dn="dc=example,dc=test",
        tls_server_name="directory0.example.test",
        mfa_support=False,
        certificate=cert,
        authorization_flow=Flow.objects.get(slug="default-authentication-flow"),
        invalidation_flow=Flow.objects.get(slug="default-invalidation-flow"),
    )
    app = Application.objects.create(name="Test", slug="test-ldap", provider=provider)
    PolicyBinding.objects.create(target=app, user=reader, order=0)
    reader.assign_perms_to_managed_role(
        "authentik_providers_ldap.search_full_directory", provider
    )
    outpost = Outpost.objects.create(name="fixture", type=OutpostType.LDAP)
    outpost.providers.add(provider)
    outpost.build_user_permissions(outpost.user, rebuild=True)
    os.umask(0o077)
    Path("/tmp/outpost").write_text(
        "AUTHENTIK_HOST=http://127.0.0.1:9000\nAUTHENTIK_TOKEN="
        + outpost.token.key
        + "\nAUTHENTIK_LOG_LEVEL=warning\n"
    )


def edit():
    device = User.objects.get(username="device2")
    camera = Group.objects.get(name="camera")
    camera.users.remove(device)
    data = json.loads(Path("/tmp/inputs").read_bytes())
    human = User.objects.get(username="human")
    print("ACK ready", flush=True)
    for line in sys.stdin:
        name = line.strip()
        with transaction.atomic():
            if name in ("add", "restore"):
                camera.users.add(device)
            elif name == "remove":
                camera.users.remove(device)
            elif name == "rename":
                camera.name = "renamed"
                camera.save()
                device.username = "renamed-device"
                device.save()
            elif name in ("disable", "enable"):
                device.is_active = name == "enable"
                device.save()
            elif name in data["changes"]:
                document = data["changes"][name]
                camera.attributes = (
                    {} if document is None else {"lanrithPolicy": document}
                )
                camera.save()
            elif name in ("duplicate", "unique"):
                human.attributes = (
                    device.attributes.copy() if name == "duplicate" else {}
                )
                human.save()
            elif name == "recreate_user":
                username = device.username
                attributes = device.attributes.copy()
                device.delete()
                device = User.objects.create(
                    username=username, name="New device", attributes=attributes
                )
            elif name == "delete":
                camera.delete()
            elif name == "recreate_group":
                camera = Group.objects.create(
                    name="renamed", attributes={"lanrithPolicy": data["policy"]}
                )
            elif name == "empty_scope":
                Group.objects.filter(name__in=["renamed", "spare", "nested"]).delete()
            else:
                raise ValueError("Unknown action")
        print("ACK " + name, flush=True)


if os.environ.get("POLICY_ACTION") == "create":
    with transaction.atomic():
        create()
    print("ACK created", flush=True)
elif os.environ.get("POLICY_ACTION") == "rotate":
    PasswordDevice.set_password(
        User.objects.get(username="policy-reader"), Path("/tmp/rotate").read_text()
    )
    print("ACK rotated", flush=True)
elif os.environ.get("POLICY_ACTION") == "edit":
    edit()
else:
    raise RuntimeError("No fixture action")
