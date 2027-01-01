"""Synthetic records only. Never publish test keys, measurements or approvals."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from qualification import acceptance as gate
from qualification import performance as p


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def fixture(root):
    def save(name, raw):
        (root / name).write_bytes(raw)
        return {"file": name, "sha256": digest(raw)}

    image = root / "synthetic.img"
    image.write_bytes(b"not a qualification image")
    inventory = {
        key: save(key + ".json", canonical({"synthetic": key}))
        for key in gate.ENVIRONMENT
    }
    profile = {
        "agent": "a" * 40,
        "lanrith": "b" * 40,
        "architecture": "amd64",
        "isolated": True,
        "inventory_sha256": digest(canonical(inventory)),
        "image_sha256": digest(image.read_bytes()),
        "warmup_ns": 2 * p.SECOND,
        "timeline_sha256": digest(b"fixed workload"),
        "sample_seconds": 60,
        "withdrawal_ns": 2 * p.SECOND,
        "recovery_seconds": 120,
        "ceilings": dict.fromkeys(p.RESOURCES, 10000),
        "ordinary_reserve": p.MINIMUM_RESERVE,
        "conntrack_capacity": 10000 + p.MINIMUM_RESERVE,
        "recovered": {"queue_depth": 5, "transient_entries": 5},
    }
    profile["ceilings"]["dynamic_flows"] = p.DYNAMIC_CEILING
    fingerprint = digest(canonical(profile))
    counts = dict.fromkeys(p.VIOLATIONS, 0)

    def stage(name, start, finish):
        records = {}
        for key in gate.FILES:
            raw = canonical({"synthetic": key})
            if key == "skips":
                raw = b"[]"
            if key == "verdicts":
                raw = canonical(
                    {
                        test: {
                            case: {
                                "observations": 1,
                                "controls": 1,
                                "failed_attempts": 0,
                                "inconclusive": 0,
                                "result": "pass",
                                "evidence_ref": f"{name}/{test}/{case}",
                            }
                            for case in names.split()
                        }
                        for test, names in gate.CASES.items()
                    }
                )
            records[key] = save(name + "_" + key + ".json", raw)
        return {
            "profile_sha256": fingerprint,
            "start_ns": start,
            "finish_ns": finish,
            "evidence": records,
            "violations": counts.copy(),
        }

    start = 10 * p.SECOND
    runs = []
    for i in range(6):
        start += profile["warmup_ns"]
        size = 1000 if i % 2 == 0 else 980
        raw = bytearray()
        for j in range(p.TRIAL_SECONDS):
            tx = j * p.SECOND + i
            # Exactly 1% outliers. The nearest-rank 99th percentile is
            # the last sample *outside* this tail.
            delay = 11 + i % 2 * p.MS + (50_000_000 if j % 100 == 0 else 0)
            raw.extend(p.PACKET.pack(j + 1, tx, tx + delay, size))
        runs.append(
            dict(
                mode="enforce" if i % 2 else "disabled",
                pair=i // 2 + 1,
                start_ns=start,
                duration_ns=p.TRIAL_SECONDS * p.SECOND,
                warmup_ns=profile["warmup_ns"],
                violations=counts.copy(),
                profile_sha256=fingerprint,
                timeline_sha256=profile["timeline_sha256"],
                sent=p.TRIAL_SECONDS,
                received=p.TRIAL_SECONDS,
                payload_bytes=size * p.TRIAL_SECONDS,
                **save(f"capture_{i}.bin", raw),
            )
        )
        start += p.TRIAL_SECONDS * p.SECOND
    start += profile["warmup_ns"]
    soak = bytearray()
    for i in range(p.SOAK_SECONDS // 60):
        resources = dict.fromkeys(p.RESOURCES, 1)
        resources["queue_depth"] = 10 if i == 4 else 0
        interval = {
            "start_s": i * 60,
            "sent": 50,
            "received": 50,
            "payload_bytes": 50000,
            "p99_ns": 1000,
            "max_withdrawal_ns": 2 * p.SECOND,
            "resources": resources,
            "violations": counts,
            "provider_online": (i != 3),
            "withdrawals": 1,
            "session_changes": 1,
            "rule_changes": 1,
        }
        soak.extend(canonical(interval) + b"\n")
    runs.append(
        dict(
            mode="enforce",
            pair=0,
            start_ns=start,
            duration_ns=p.SOAK_SECONDS * p.SECOND,
            warmup_ns=profile["warmup_ns"],
            profile_sha256=fingerprint,
            **save("soak.jsonl", soak),
        )
    )
    return {
        "schema": 1,
        "profile": profile,
        "inventory": inventory,
        "vm": stage("vm", 1, 2),
        "isolated_lab": stage("lab", 3, start + p.SOAK_SECONDS * p.SECOND),
        "runs": runs,
        "approvals": dict.fromkeys(gate.catalogue()["criteria"], "pass"),
    }


class Acceptance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "bundle"
        self.root.mkdir()
        self.data = fixture(self.root)

    def review(self):
        return gate.review(
            self.root, self.data, self.root / "synthetic.img", "a" * 40, "b" * 40
        )

    def test_required_evidence_contract(self):
        # Independent expectations for the released evidence format. Reading
        # the implementation's tables here would silently allow dropped gates.
        expected = {
            "AC01": ["T01", "T03"],
            "AC02": ["T01", "T02", "T07"],
            "AC03": ["T01", "T08", "T09", "T11"],
            "AC04": ["T03", "T05"],
            "AC05": ["T04", "T05", "T12"],
            "AC06": ["T01", "T02", "T06", "T07"],
            "AC07": ["T02", "T06"],
            "AC08": ["T02", "T07"],
            "AC09": ["T06", "T07"],
            "AC10": ["T03", "T05", "T08", "T11"],
            "AC11": ["T05", "T07", "T08"],
            "AC12": ["T09"],
            "AC13": ["T08", "T10"],
            "AC14": ["T03", "T04", "T10", "T11"],
            "AC15": ["T08", "T09"],
            "AC16": ["T12"],
            "AC17": ["T01", "T12"],
            "AC18": ["T12"],
            "AC19": ["T11"],
        }
        catalogue = gate.catalogue()
        self.assertEqual(catalogue["criteria"], expected)
        procedures = catalogue["procedures"]
        counts = (9, 10, 12, 12, 8, 9, 13, 14, 6, 9, 6, 25)
        self.assertEqual(set(procedures), {p for row in expected.values() for p in row})
        for index, count in enumerate(counts, 1):
            cases = procedures[f"T{index:02}"]
            self.assertEqual(len(cases), count)
            self.assertEqual(len(set(cases)), count)
        self.assertEqual(procedures["T12"], [f"radius_{n:02}" for n in range(1, 26)])

    def test_missing_case_blocks_each_stage(self):
        for stage in ("vm", "isolated_lab"):
            record = self.data[stage]["evidence"]["verdicts"]
            path = self.root / record["file"]
            original = path.read_bytes()
            for procedure, cases in gate.catalogue()["procedures"].items():
                data = json.loads(original)
                del data[procedure][cases[-1]]
                bad = canonical(data)
                path.write_bytes(bad)
                record["sha256"] = digest(bad)
                with (
                    self.subTest(stage=stage, procedure=procedure),
                    self.assertRaises(p.Blocked),
                ):
                    self.review()
            path.write_bytes(original)
            record["sha256"] = digest(original)

    def test_exact_limits_and_nearest_rank(self):
        measured = self.review()["performance"]
        self.assertEqual(measured["pairs"][2]["disabled"]["p99_ns"], 11)
        self.assertEqual(measured["pairs"][2]["enforce"]["p99_ns"], p.MS + 11)
        self.assertEqual(measured["soak"]["provider_recoveries"], 1)
        half = {
            "measured_seconds": p.TRIAL_SECONDS,
            "p99_ns": 55,
            "payload_bits": 10**18,
        }
        with self.assertRaisesRegex(p.Blocked, "throughput"):
            p.compare(half, dict(half, payload_bits=98 * 10**16 - 1))
        with self.assertRaisesRegex(p.Blocked, "latency"):
            p.compare(half, dict(half, p99_ns=56 + p.MS))

    def test_profile_preserves_ordinary_connection_capacity(self):
        profile = self.data["profile"]
        self.assertEqual(p.profile_limits(profile), 60)
        for change, reason in [
            ({"ordinary_reserve": p.MINIMUM_RESERVE - 1}, "ordinary_reserve"),
            (
                {"conntrack_capacity": profile["conntrack_capacity"] - 1},
                "ordinary_reserve",
            ),
            (
                {
                    "ceilings": dict(
                        profile["ceilings"], dynamic_flows=p.DYNAMIC_CEILING + 1
                    )
                },
                "dynamic_ceiling",
            ),
            (
                {
                    "conntrack_capacity": p.DYNAMIC_CEILING + p.MINIMUM_RESERVE - 1,
                    "ceilings": dict(
                        profile["ceilings"], dynamic_flows=1, total_conntrack=1
                    ),
                },
                "ordinary_reserve",
            ),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(p.Blocked, reason):
                p.profile_limits(dict(profile, **change))

    def test_wrong_mode_capture_loss_fingerprint_approvals_and_overlap(self):
        runs = self.data["runs"]
        for item, key, bad in [
            (runs[1], "mode", "disabled"),
            (runs[2], "start_ns", 100),
            (runs[0], "timeline_sha256", "f" * 64),
            (runs[0], "received", 1799),
            (runs[0], "duration_ns", 1),
            (runs[0], "profile_sha256", "d" * 64),
            (runs[1], "sha256", runs[0]["sha256"]),
            (runs[1], "warmup_ns", 0),
            (self.data["approvals"], "AC19", "pending"),
            (self.data["vm"], "finish_ns", 12),
            (self.data["vm"]["violations"], "verdict_errors", 1),
        ]:
            original = item[key]
            item[key] = bad
            with self.subTest(key=key), self.assertRaises(p.Blocked):
                self.review()
            item[key] = original

    def test_missed_withdrawal_sample_gap_limits_and_incomplete_recovery(self):
        soak = self.data["runs"][-1]
        path = self.root / soak["file"]
        lines = path.read_bytes().splitlines()
        for index, key, value in [
            (0, "max_withdrawal_ns", 2 * p.SECOND + 1),
            (4, "start_s", 5),
            (5, "resources", dict.fromkeys(p.RESOURCES, 99999)),
            (-1, "provider_online", False),
            (5, "resources", dict.fromkeys(p.RESOURCES, 6)),
        ]:
            edited = lines.copy()
            edited[index] = canonical(dict(json.loads(lines[index]), **{key: value}))
            data = b"\n".join(edited) + b"\n"
            path.write_bytes(data)
            with self.subTest(key=key), self.assertRaises(p.Blocked):
                p.soak(self.root, dict(soak, sha256=digest(data)), self.data["profile"])

    def test_signatures_and_tampering(self):
        public = self.root.parent / "test.pem"
        private = self.root.parent / "temporary.key"
        manifest = self.root / "manifest.json"
        manifest.write_bytes(canonical(self.data))
        for args in (
            [
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-out",
                private,
            ],
            ["pkey", "-in", private, "-pubout", "-out", public],
            [
                "dgst",
                "-sha256",
                "-sign",
                private,
                "-out",
                self.root / "manifest.sig",
                manifest,
            ],
        ):
            subprocess.run(["openssl", *args], check=True, capture_output=True)
        self.assertEqual(gate.signed(self.root, public), self.data)
        manifest.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(p.Blocked, "signature"):
            gate.signed(self.root, public)
        with self.assertRaisesRegex(p.Blocked, "duplicate_field"):
            p.decode(b'{"a":1,"a":2}')
        (self.root / "capture_0.bin").write_bytes(b"")
        with self.assertRaisesRegex(p.Blocked, "incomplete_capture"):
            self.review()


if __name__ == "__main__":
    unittest.main()
