"""Read a signed, offline evidence bundle. This command has no router transport."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from qualification import performance as perf
from qualification.performance import Blocked, decode, keys, number, require, sha

# Each case is a test of all the assertions under the corresponding
# procedure in the specification. A rerun never erases an observed violation.
CASES = {
    "T01": "baseline h_x_m_spare first_match live_membership ordered_catchall static_takeover syn_only return_veto guards_logs",
    "T02": "host cidr network internet endpoint_union overlap_orders expiry_boundaries ranges invalid_documents fuzz",
    "T03": "authentik microsoft_ad samba_ad tls_rotation unpaged paging ranges direct_membership rename deletion inconsistent_read stale_replica",
    "T04": "journal_authority rotation replay restart session_reuse nat64_session_reuse nas_epoch skew_then_valid placement dhcp_dispute ipv6_privacy conflict",
    "T05": "profiles simulated_deadlines busy_kernel withdrawal_races accounting_tick suspend clock_loss renewal",
    "T06": "tcp udp icmp4 icmp6 sctp portless fragments extension_headers wrong_interface",
    "T07": "wan_inbound wan_outbound wan_offline stale_wan prefix_change hairpin nat64 nat46 translation_chain static_veto both_legs pool_return reused_echo",
    "T08": "clean_install time_wait crash_matrix competing_writer drift stale_proposal interface_reuse migration upgrade rollback uninstall shadow disabled emergency",
    "T09": "address_retirement foreign_zone same_ip_independent tuple_reuse continuous_grants retirement_fault",
    "T10": "admission shadow_diff explanation loss installation_health audit_pagination access_control redaction resource_limits",
    "T11": "maxima one_over slow_small cpu_contention queue_overflow withdrawal_under_load",
    "T12": " ".join(f"radius_{i:02}" for i in range(1, 26)),
}
AC = [
    (1, 3),
    (1, 2, 7),
    (1, 8, 9, 11),
    (3, 5),
    (4, 5, 12),
    (1, 2, 6, 7),
    (2, 6),
    (2, 7),
    (6, 7),
    (3, 5, 8, 11),
    (5, 7, 8),
    (9,),
    (8, 10),
    (3, 4, 10, 11),
    (8, 9),
    (12,),
    (1, 12),
    (12,),
    (11,),
]
ENVIRONMENT = {
    "hardware",
    "offloads",
    "nas",
    "providers",
    "interfaces",
    "owner",
    "previous_image",
    "workload",
    "clock",
    "capture_points",
    "capacity",
    "packages",
    "source_trees",
}
FILES = {
    "baseline",
    "topology",
    "inputs",
    "packet_results",
    "state_diffs",
    "timings",
    "skips",
    "verdicts",
}


def catalogue():
    return {
        "procedures": {test: names.split() for test, names in CASES.items()},
        "criteria": {
            f"AC{i:02}": [f"T{t:02}" for t in tests] for i, tests in enumerate(AC, 1)
        },
    }


def bounded(path, limit):
    require(
        not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit,
        "file_size",
    )
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "file_size")
    return data


def check_digest(path, expected):
    sha(expected)
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size > 0,
        "artifact_missing",
    )
    with path.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == expected,
            "artifact_integrity",
        )


def signed(root, public_key):
    # The trust anchor comes from the operator, outside the bundle.
    require(
        not public_key.resolve().is_relative_to(root.resolve()), "bundled_trust_anchor"
    )
    manifest = root / "manifest.json"
    signature = root / "manifest.sig"
    raw = bounded(manifest, 4 * 1024 * 1024)
    bounded(signature, 16384)
    key = bounded(public_key, 16384)
    require(key.startswith(b"-----BEGIN PUBLIC KEY-----"), "public_key")
    checked = subprocess.run(
        [
            "openssl",
            "dgst",
            "-sha256",
            "-verify",
            str(public_key.absolute()),
            "-signature",
            str(signature.absolute()),
        ],
        input=raw,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
        check=False,
    )
    require(checked.returncode == 0, "signature")
    return decode(raw)


def record(root, item):
    keys(item, {"file", "sha256"})
    name = item["file"]
    require(
        type(name) is str and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", name),
        "file",
    )
    path = root / name
    check_digest(path, item["sha256"])
    return path


def check_stage(root, stage, profile_hash):
    keys(stage, {"profile_sha256", "start_ns", "finish_ns", "evidence", "violations"})
    require(sha(stage["profile_sha256"]) == profile_hash, "stage_profile")
    require(number(stage["finish_ns"]) > number(stage["start_ns"], 1), "stage_time")
    perf.violations(stage["violations"])
    keys(stage["evidence"], FILES)
    files = {k: record(root, v) for k, v in stage["evidence"].items()}
    require(len(set(files.values())) == len(FILES), "evidence_reuse")
    require(decode(bounded(files["skips"], 65536)) == [], "mandatory_skips")
    results = decode(bounded(files["verdicts"], 4 * 1024 * 1024))
    keys(results, CASES)
    for procedure, names in CASES.items():
        cases = results[procedure]
        keys(cases, names.split())
        for case in cases.values():
            keys(
                case,
                {
                    "result",
                    "observations",
                    "controls",
                    "failed_attempts",
                    "inconclusive",
                    "evidence_ref",
                },
            )
            require(
                case["result"] == "pass"
                and number(case["observations"], 1)
                and number(case["controls"], 1),
                procedure,
            )
            require(
                number(case["failed_attempts"]) == number(case["inconclusive"]) == 0,
                procedure,
            )
            require(
                type(case["evidence_ref"]) is str
                and 0 < len(case["evidence_ref"].strip()) <= 160,
                "evidence_reference",
            )


def review(root, manifest, image, agent, lanrith):
    keys(
        manifest,
        {"schema", "profile", "inventory", "vm", "isolated_lab", "runs", "approvals"},
    )
    require(number(manifest["schema"]) == 1, "version")
    profile = manifest["profile"]
    keys(
        profile,
        {
            "image_sha256",
            "agent",
            "lanrith",
            "inventory_sha256",
            "timeline_sha256",
            "warmup_ns",
            "ceilings",
            "ordinary_reserve",
            "conntrack_capacity",
            "recovered",
            "sample_seconds",
            "recovery_seconds",
            "withdrawal_ns",
            "isolated",
            "architecture",
        },
    )
    require(profile["isolated"] is True and profile["architecture"] == "amd64", "lab")
    check_digest(image, profile["image_sha256"])
    for label, expected in (("agent", agent), ("lanrith", lanrith)):
        require(
            re.fullmatch("[0-9a-f]{40}", expected) and expected == profile[label],
            "revision",
        )
    inventory = manifest["inventory"]
    keys(inventory, ENVIRONMENT)
    for item in inventory.values():
        record(root, item)

    def fingerprint(value):
        return hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    require(fingerprint(inventory) == sha(profile["inventory_sha256"]), "inventory")
    stages = manifest["vm"], manifest["isolated_lab"]
    for stage in stages:
        check_stage(root, stage, fingerprint(profile))
    vm, lab = stages
    require(vm["finish_ns"] <= lab["start_ns"], "vm_first")
    require(
        vm["evidence"]["verdicts"]["sha256"] != lab["evidence"]["verdicts"]["sha256"],
        "stage_reuse",
    )
    perf.profile_limits(profile)
    runs = manifest["runs"]
    results = perf.evaluate(root, profile, runs)
    require(
        runs[0]["start_ns"] - profile["warmup_ns"] >= lab["start_ns"]
        and runs[-1]["start_ns"] + runs[-1]["duration_ns"] <= lab["finish_ns"],
        "outside_lab",
    )
    approvals = manifest["approvals"]
    keys(approvals, catalogue()["criteria"])
    require(all(v == "pass" for v in approvals.values()), "unsigned_criteria")
    return {
        "schema": 1,
        "result": "evidence_complete",
        "profile_sha256": fingerprint(profile),
        "image_sha256": profile["image_sha256"],
        "agent": agent,
        "lanrith": lanrith,
        "criteria": approvals,
        "performance": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("catalogue")
    verify = commands.add_parser("verify")
    verify.add_argument("bundle", type=Path)
    for name in ("public-key", "image", "agent", "lanrith"):
        verify.add_argument(
            "--" + name,
            required=True,
            type=Path if name in ("public-key", "image") else str,
        )
    args = parser.parse_args()
    if args.command == "catalogue":
        print(json.dumps(catalogue(), sort_keys=True, indent=2))
        return 0
    try:
        data = signed(args.bundle, args.public_key)
        result = review(args.bundle, data, args.image, args.agent, args.lanrith)
    except (
        OSError,
        ValueError,
        KeyError,
        OverflowError,
        RecursionError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "result": "blocked",
                    "reason": str(error)
                    if isinstance(error, Blocked)
                    else "evidence_invalid",
                }
            )
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
