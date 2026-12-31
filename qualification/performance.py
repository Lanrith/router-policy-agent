"""Offline T11 measurement. Only read captures from explicitly isolated labs."""

import hashlib
import json
import re
import struct
from array import array
from pathlib import Path

SECOND = 1_000_000_000
MS = 1_000_000
TRIAL_SECONDS = 30 * 60
SOAK_SECONDS = 24 * 60 * 60
DYNAMIC_CEILING = 8192
MINIMUM_RESERVE = 8192
PACKET = struct.Struct("!QQQI")  # sequence, ingress ns, delivery ns, payload bytes
RESOURCES = {
    "rss_bytes",
    "storage_bytes",
    "log_bytes",
    "worker_count",
    "socket_bytes",
    "queue_depth",
    "transient_entries",
    "dynamic_flows",
    "total_conntrack",
    "expanded_entries",
    "retry_count",
    "processing_ns",
}
VIOLATIONS = {
    "missed_deadlines",
    "resets",
    "unrelated_loss",
    "verdict_errors",
    "capture_drops",
    "exhaustions",
}


class Blocked(ValueError):
    """A release condition failed or the evidence was incomplete."""


def require(check, reason):
    if not check:
        raise Blocked(reason)


def keys(value, expected):
    require(type(value) is dict and set(value) == set(expected), "fields")


def number(value, low=0, high=2**64 - 1):
    require(type(value) is int and low <= value <= high, "integer")
    return value


def sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "digest")
    return value


def decode(data):
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), "duplicate_field")
        return value

    def invalid(_):
        raise Blocked("number")

    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique,
        parse_float=invalid,
        parse_constant=invalid,
    )


def measurements(root, item, suffix):
    name = item["file"]
    require(
        type(name) is str
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}" + re.escape(suffix), name),
        "measurement_name",
    )
    path = root / name
    require(not path.is_symlink() and path.is_file(), "measurement_missing")
    sha(item["sha256"])
    return path


def violations(counts):
    keys(counts, VIOLATIONS)
    for label, count in counts.items():
        require(number(count) == 0, label)


def _rank(counts, rank):
    for index, count in enumerate(counts):
        if rank <= count:
            return index, rank
        rank -= count
    raise Blocked("rank")


def _packets(path, digest):
    # The second pass must see the same bytes as the first.
    checksum = hashlib.sha256()
    with path.open("rb") as records:
        while data := records.read(PACKET.size * 32768):
            require(len(data) % PACKET.size == 0, "partial_packet")
            checksum.update(data)
            yield from PACKET.iter_unpack(data)
    require(checksum.hexdigest() == digest, "measurement_integrity")


def trial(root: Path, item: dict) -> dict:
    """Compute unrounded p99 with bounded memory, independent of packet count."""
    path = measurements(root, item, ".bin")
    total = number(item["received"], 1)
    require(
        total == number(item["sent"], 1) and path.stat().st_size == total * PACKET.size,
        "incomplete_capture",
    )
    require(number(item["duration_ns"]) == TRIAL_SECONDS * SECOND, "trial_duration")
    violations(item["violations"])
    milliseconds = array("Q", [0]) * (TRIAL_SECONDS * 1000 + 1)
    seen = bytearray(TRIAL_SECONDS)
    count = 0
    payload = 0
    previous = 0
    for seq, tx, rx, size in _packets(path, item["sha256"]):
        count += 1
        require(
            seq == count and size > 0 and previous <= tx <= rx < item["duration_ns"],
            "packet_order",
        )
        seen[tx // SECOND] = 1
        previous = tx
        payload += size
        milliseconds[(rx - tx) // MS] += 1
    require(
        all(seen) and count == total and number(item["payload_bytes"], 1) == payload,
        "capture_coverage",
    )
    bucket, rank = _rank(milliseconds, (total * 99 + 99) // 100)
    nanoseconds = array("Q", [0]) * MS
    for _, tx, rx, _ in _packets(path, item["sha256"]):
        latency = rx - tx
        if latency // MS == bucket:
            nanoseconds[latency % MS] += 1
    residue, _ = _rank(nanoseconds, rank)
    return {
        "packets": count,
        "payload_bits": payload * 8,
        "measured_seconds": TRIAL_SECONDS,
        "p99_ns": bucket * MS + residue,
    }


def compare(disabled: dict, enforce: dict):
    """Exact inequalities, with no averaging or rounding across trials."""
    before = number(disabled["payload_bits"], 1)
    after = number(enforce["payload_bits"], 1)
    require(
        number(disabled["measured_seconds"])
        == number(enforce["measured_seconds"])
        == TRIAL_SECONDS,
        "intervals",
    )
    require(100 * after >= 98 * before, "throughput")
    require(number(enforce["p99_ns"]) <= number(disabled["p99_ns"]) + MS, "latency")


def profile_limits(profile):
    limits = profile["ceilings"]
    keys(limits, RESOURCES)
    for limit in limits.values():
        number(limit, 1)
    capacity = number(profile["conntrack_capacity"], 1)
    reserve = number(profile["ordinary_reserve"], 1)
    require(
        reserve >= MINIMUM_RESERVE
        and capacity - max(limits["total_conntrack"], DYNAMIC_CEILING) >= reserve,
        "ordinary_reserve",
    )
    require(
        limits["dynamic_flows"] <= min(limits["total_conntrack"], DYNAMIC_CEILING),
        "dynamic_ceiling",
    )
    recovered = profile["recovered"]
    keys(recovered, {"queue_depth", "transient_entries"})
    for metric, threshold in recovered.items():
        require(number(threshold) < limits[metric], "recovery_threshold")
    period = number(profile["sample_seconds"], 1, 60)
    require(
        not SOAK_SECONDS % period
        and number(profile["recovery_seconds"], period) <= SOAK_SECONDS,
        "sampling",
    )
    number(profile["withdrawal_ns"], 1)
    return period


def soak(root: Path, item: dict, profile: dict) -> dict:
    period = profile_limits(profile)
    require(number(item["duration_ns"]) == SOAK_SECONDS * SECOND, "soak_duration")
    path = measurements(root, item, ".jsonl")
    digest = hashlib.sha256()
    count = payload = worst = latency = 0
    totals = dict.fromkeys(("session_changes", "rule_changes", "withdrawals"), 0)
    peaks = dict.fromkeys(RESOURCES, 0)
    outage = False
    recovery = None
    cycles = 0
    with path.open("rb") as stream:
        while raw := stream.readline(16385):
            require(len(raw) <= 16384 and raw.endswith(b"\n"), "soak_record")
            digest.update(raw)
            row = decode(raw)
            keys(
                row,
                {
                    "start_s",
                    "sent",
                    "received",
                    "payload_bytes",
                    "p99_ns",
                    "max_withdrawal_ns",
                    "resources",
                    "violations",
                    "provider_online",
                    *totals,
                },
            )
            require(number(row["start_s"]) == count * period, "soak_gap")
            count += 1
            require(count * period <= SOAK_SECONDS, "soak_excess")
            violations(row["violations"])
            require(number(row["sent"], 1) == number(row["received"], 1), "soak_loss")
            payload += number(row["payload_bytes"], 1)
            latency = max(latency, number(row["p99_ns"]))
            for key in totals:
                totals[key] += number(row[key])
            delay = number(row["max_withdrawal_ns"])
            require((row["withdrawals"] > 0) or delay == 0, "withdrawal_record")
            require(delay <= profile["withdrawal_ns"], "withdrawal")
            worst = max(worst, delay)
            resources = row["resources"]
            keys(resources, RESOURCES)
            for key, value in resources.items():
                require(number(value) <= profile["ceilings"][key], "ceiling_" + key)
                peaks[key] = max(peaks[key], value)
            require(
                resources["dynamic_flows"] <= resources["total_conntrack"], "occupancy"
            )
            require(type(row["provider_online"]) is bool, "provider_state")
            if not row["provider_online"]:
                require(count > 1 and recovery is None, "outage_sequence")
                outage = True
                continue
            if outage:
                cycles += 1
                outage = False
                recovery = row["start_s"]
            drained = all(resources[k] <= v for k, v in profile["recovered"].items())
            if not drained and recovery is None:
                recovery = row["start_s"]
            if recovery is not None:
                require(
                    count * period - recovery <= profile["recovery_seconds"],
                    "recovery_deadline",
                )
                if drained:
                    recovery = None
    require(digest.hexdigest() == item["sha256"], "measurement_integrity")
    require(
        count * period == SOAK_SECONDS and cycles and all(totals.values()),
        "soak_coverage",
    )
    require(not outage and recovery is None, "incomplete_recovery")
    return dict(
        totals,
        intervals=count,
        measured_seconds=SOAK_SECONDS,
        provider_recoveries=cycles,
        max_withdrawal_ns=worst,
        payload_bits=payload * 8,
        worst_interval_p99_ns=latency,
        peaks=peaks,
    )


def evaluate(root: Path, profile: dict, runs: list) -> dict:
    """Require six distinct halves and a soak on one locked profile."""
    require(type(runs) is list and len(runs) == 7, "runs")
    warm = number(profile["warmup_ns"], 1)
    end = 0
    pairs = [{} for _ in range(3)]
    used = set()
    base = {
        "mode",
        "pair",
        "warmup_ns",
        "start_ns",
        "duration_ns",
        "file",
        "sha256",
        "profile_sha256",
    }
    fingerprint = hashlib.sha256(
        json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    for index, item in enumerate(runs):
        fields = (
            base
            if index == 6
            else base
            | {"sent", "received", "payload_bytes", "violations", "timeline_sha256"}
        )
        keys(item, fields)
        require(sha(item["profile_sha256"]) == fingerprint, "profile_changed")
        require(
            number(item["warmup_ns"]) == warm
            and number(item["start_ns"]) >= end + warm,
            "run_overlap",
        )
        end = item["start_ns"] + number(item["duration_ns"])
        require(sha(item["sha256"]) not in used, "reused_capture")
        used.add(item["sha256"])
        if index == 6:
            require(
                item["mode"] == "enforce" and number(item["pair"]) == 0, "soak_mode"
            )
            break
        pair = pairs[index // 2]
        mode = item["mode"]
        require(
            mode in ("disabled", "enforce")
            and mode not in pair
            and number(item["pair"]) == index // 2 + 1,
            "pair",
        )
        require(
            sha(item["timeline_sha256"]) == sha(profile["timeline_sha256"]),
            "workload_changed",
        )
        pair[mode] = trial(root, item)
        if len(pair) == 2:
            compare(**pair)
    return {"pairs": pairs, "soak": soak(root, runs[-1], profile)}
