"""Live allowlist pools: window sealing, web-attack exclusion, families, splits and recipe use."""
from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import tempfile
import unittest

from tools.label_live_benign import MANIFEST, assemble, family, label_window
from tools.training_data import prepare, sha256

REPO = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 11, 20, tzinfo=UTC).timestamp()  # Window start; warm-up hour before it.


def conn(uid, offset, orig="192.0.2.20", resp="192.0.2.1", port=53, proto="udp", state="SF", history="Dd",
         **extra):
    return {"ts": T0 + offset, "uid": uid, "id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp,
            "id.resp_p": port, "proto": proto, "duration": 0.01, "orig_bytes": 40, "resp_bytes": 80,
            "conn_state": state, "missed_bytes": 0, "history": history, "orig_pkts": 1, "orig_ip_bytes": 68,
            "resp_pkts": 1, "resp_ip_bytes": 108, **extra}


class LiveBenignTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()

    def hourly(self, kind, stamp, rows):
        (self.logs / f"{kind}.{stamp}.log").write_text("".join(json.dumps(r) + "\n" for r in rows))

    def window(self, conns_by_hour, http=()):
        for stamp, rows in conns_by_hour.items():
            self.hourly("conn", stamp, rows)
        if http:
            self.hourly("http", "2026-11-20-00-00-00", http)
        return assemble(self.logs, "2026-11-20T00:00:00Z", "2026-11-20T02:00:00Z", 1, self.root / "w1")

    def policy(self, **exclusions):
        value = {
            "schema_version": 1, "label_tier": "allowlist-benign",
            "session": {"session_id": "w1", "manifest_sha256": sha256(self.root / "w1" / MANIFEST),
                        "attestation": "No deliberate attack traffic (unit test)."},
            "networks": {"lan": ["192.0.2.0/24"], "gateway": ["192.0.2.1/32"], "site": ["192.0.2.80/32"]},
            "exclusions": {"windows": [], "pad_seconds": 0, "max_client_errors_per_connection": 3,
                           "max_distinct_destination_ports_per_minute": 20,
                           "max_distinct_destination_hosts_per_minute": 20, **exclusions},
            "rules": [
                {"name": "dns", "rationale": "resolver", "proto": ["udp", "tcp"], "orig_hosts": ["lan"],
                 "resp_hosts": ["gateway"], "resp_ports": [53], "conn_states": ["SF", "REJ"]},
                {"name": "site", "rationale": "personal site via proxy", "proto": ["tcp"], "resp_hosts": ["site"],
                 "resp_ports": [80]},
            ]}
        path = self.root / "policy.json"
        path.write_text(json.dumps(value))
        return path

    def test_assemble_keeps_rotation_order_and_refuses_partial_records(self):
        manifest = self.window({"2026-11-19-23-00-00": [conn("warm", -1800)],
                                "2026-11-20-00-00-00": [conn("a", 10)],
                                "2026-11-20-00-46-57": [conn("b", 2900)],
                                "2026-11-20-02-00-00": [conn("after", 7300)]})
        self.assertEqual([s["name"] for s in manifest["sources"]],
                         ["conn.2026-11-19-23-00-00.log", "conn.2026-11-20-00-00-00.log",
                          "conn.2026-11-20-00-46-57.log"])
        uids = [json.loads(l)["uid"] for l in (self.root / "w1/zeek/conn.log").read_text().splitlines()]
        self.assertEqual(uids, ["warm", "a", "b"])
        with self.assertRaisesRegex(ValueError, "already exists"):
            assemble(self.logs, "2026-11-20T00:00:00Z", "2026-11-20T02:00:00Z", 1, self.root / "w1")
        (self.logs / "conn.2026-11-20-01-00-00.log").write_text('{"uid": "cut"')
        with self.assertRaisesRegex(ValueError, "mid-record"):
            assemble(self.logs, "2026-11-20T00:00:00Z", "2026-11-20T02:00:00Z", 1, self.root / "w2")
        with self.assertRaisesRegex(ValueError, "whole UTC hour"):
            assemble(self.logs, "2026-11-20T00:30:00Z", "2026-11-20T02:00:00Z", 1, self.root / "w3")

    def test_web_attacks_warmup_and_windows_are_never_labeled(self):
        self.window({"2026-11-19-23-00-00": [conn("warm", -60)],
                     "2026-11-20-00-00-00": [
                         conn("dns", 100), conn("site-ok", 110, orig="192.0.2.30", resp="192.0.2.80", port=80,
                                                proto="tcp", history="ShADadFf"),
                         conn("site-probe", 120, orig="192.0.2.30", resp="192.0.2.80", port=80, proto="tcp",
                              history="ShADadFf"),
                         conn("site-404s", 130, orig="192.0.2.30", resp="192.0.2.80", port=80, proto="tcp",
                              history="ShADadFf"),
                         conn("in-window", 500)]},
                    http=[{"uid": "site-ok", "uri": "/", "status_code": 200},
                          {"uid": "site-probe", "uri": "/", "status_code": 200},
                          {"uid": "site-probe", "uri": "/.env", "status_code": 404},
                          *({"uid": "site-404s", "uri": f"/guess{i}", "status_code": 404} for i in range(3))])
        policy = self.policy(windows=[{"start_utc": datetime.fromtimestamp(T0 + 490, UTC).isoformat(),
                                       "end_utc": datetime.fromtimestamp(T0 + 510, UTC).isoformat(),
                                       "reason": "operator drill"}])
        report = label_window(self.root / "w1", policy, self.root / "labels", "live-unit", "2026-11-20T02:00:00Z")
        self.assertEqual(report["counts"], {"connections": 6, "outside_window": 1, "labeled": 2,
                                            "excluded_web_probe": 1, "excluded_client_errors": 1,
                                            "excluded_window": 1})
        rows = [json.loads(l) for l in (self.root / "labels/train-background.jsonl").read_text().splitlines()]
        self.assertEqual({r["conn"]["uid"] for r in rows}, {"dns", "site-ok"})
        self.assertEqual({r["source"] for r in rows}, {"live-unit-train-background"})

    def test_families_and_split_partition_rows(self):
        self.window({"2026-11-20-00-00-00": [
            conn("dns-udp", 100), conn("dns-tcp-rej", 110, proto="tcp", state="REJ", history="Sr")],
            "2026-11-20-01-00-00": [conn("late", 3700)]})
        report = label_window(self.root / "w1", self.policy(), self.root / "labels", "live-unit",
                              "2026-11-20T01:00:00Z")
        self.assertEqual(report["partitions"], {"train-background": 1, "train-hard": 1, "validation-background": 1})
        self.assertEqual(report["labeled_by_split_and_family"],
                         {"train/background": 1, "train/tcp_failed_or_reset": 1, "validation/background": 1})
        self.assertEqual(family(conn("s", 0, port=22, proto="tcp", history="ShADad"), []), "ssh")
        self.assertEqual(family(conn("e", 0, port=443, proto="tcp", history="ShAFaf"), []), "tcp_no_payload")
        self.assertEqual(family(conn("p", 0, port=80, proto="tcp", history="ShADadFf"),
                                [{"uri": "/generate_204"}]), "connectivity_probe")

    def test_policy_must_pin_this_window_and_set_the_client_error_limit(self):
        self.window({"2026-11-20-00-00-00": [conn("a", 100)]})
        policy = self.policy()
        value = json.loads(policy.read_text())
        value["session"]["manifest_sha256"] = "0" * 64
        policy.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "different window"):
            label_window(self.root / "w1", policy, self.root / "l1", "live-unit", "2026-11-20T01:00:00Z")
        policy = self.policy()
        value = json.loads(policy.read_text())
        del value["exclusions"]["max_client_errors_per_connection"]
        policy.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "max_client_errors_per_connection"):
            label_window(self.root / "w1", policy, self.root / "l2", "live-unit", "2026-11-20T01:00:00Z")
        with (self.root / "w1/zeek/conn.log").open("a") as handle:
            handle.write(json.dumps(conn("tampered", 200)) + "\n")
        with self.assertRaisesRegex(ValueError, "no longer matches"):
            label_window(self.root / "w1", self.policy(), self.root / "l3", "live-unit", "2026-11-20T01:00:00Z")
        self.assertFalse(any((self.root / name).exists() for name in ("l1", "l2", "l3")))

    def test_partitions_share_one_conn_log_in_a_v2_recipe(self):
        # The hard and background partitions become separate recipe sources over the same window context.
        self.window({"2026-11-19-23-00-00": [conn(f"warm{i}", -3000 + i * 30) for i in range(100)],
                     "2026-11-20-00-00-00": [conn("dns-udp", 100),
                                             conn("dns-tcp-rej", 110, proto="tcp", state="REJ", history="Sr")]})
        label_window(self.root / "w1", self.policy(), self.root / "labels", "live-unit", "2026-11-20T02:00:00Z")
        labels = self.root / "labels"
        label_map = REPO / "training/labels.five-class.json"
        sources = [{"path": f"labels/train-{bucket}.jsonl", "sha256": sha256(labels / f"train-{bucket}.jsonl"),
                    "provenance_path": "labels/report.json", "provenance_sha256": sha256(labels / "report.json"),
                    "label_basis": "Live allowlist rules (unit).", "origin": "homelab-live", "label_tier":
                    "allowlist-benign", "group": "live-unit-train", "split": "train",
                    "conn_log_path": "w1/zeek/conn.log", "conn_log_sha256": sha256(self.root / "w1/zeek/conn.log")}
                   for bucket in ("hard", "background")]
        recipe = self.root / "recipe.json"
        recipe.write_text(json.dumps({"schema_version": 1, "name": "live-unit", "feature_contract":
                                      "zeek-conn-window-v2", "label_map": {"path": str(label_map),
                                                                           "sha256": sha256(label_map)},
                                      "sources": sources}))
        manifest = prepare(recipe, self.root / "prepared")
        self.assertEqual([s["records"] for s in manifest["sources"]], [1, 1])


if __name__ == "__main__":
    unittest.main()
