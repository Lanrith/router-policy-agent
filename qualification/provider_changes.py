"""The ordered edits applied to one-use Authentik and Samba AD fixtures."""

import json

VIEW = {
    "id": "view",
    "direction": "to_device",
    "peer": {"network": "lan1"},
    "protocol": "tcp",
    "ports": [443],
    "reason": "isolated test",
}
EXTRA = VIEW | {"id": "extra", "ports": [444]}
MONITOR = {
    "id": "unrelated",
    "direction": "from_device",
    "peer": {"network": "lan0"},
    "protocol": "udp",
    "ports": [9000],
    "reason": "independent control",
}


def policy(*rules, schema=3):
    return json.dumps({"schema_version": schema, "rules": rules}, separators=(",", ":"))


CHANGES = {
    "restore_policy": policy(VIEW),
    "two": policy(VIEW, EXTRA),
    "unresolved": policy(VIEW, EXTRA | {"peer": {"network": "unknown"}}),
    "no_attribute": None,
    "empty_rules": policy(),
    "bad_json": "{",
    "old_schema": policy(VIEW, schema=2),
    "bad_sibling": policy(VIEW, EXTRA | {"ports": [0]}),
}
STEPS = (
    "add",
    "rename",
    "disable",
    "enable",
    "remove",
    "restore",
    "duplicate",
    "unique",
    "two",
    "unresolved",
    "two",
    "no_attribute",
    "restore_policy",
    "empty_rules",
    "restore_policy",
    "bad_json",
    "restore_policy",
    "old_schema",
    "restore_policy",
    "bad_sibling",
    "restore_policy",
    "recreate_user",
    "restore",
    "delete",
    "recreate_group",
    "add",
    "empty_scope",
)
