"""The v2 model in the app: optional v2 inputs, pinned model loading, labels and rules, exporter safety."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib import error

import joblib
import numpy as np
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import main
from app.schemas import FlowBatchRequest
from app.shadow import CONTRACT_ID, MODEL_FILE, ShadowClassifier, ShadowPrediction
from app.storage import utcnow
from sensor.zeek_features_v2 import FEATURE_ORDER, Extractor
from sensor.zeek_to_cicids import FeatureV2Stream, conn_record_to_flow, export_log_once

LABELS = ["BENIGN", "BOTNET", "BRUTE_FORCE", "DOS_DDOS", "OTHER_ATTACK"]
CONN = {"ts": 1710200000.25, "uid": "Cshadow", "id.orig_h": "10.0.0.15", "id.orig_p": 52344,
        "id.resp_h": "10.0.0.25", "id.resp_p": 443, "proto": "tcp", "duration": 1.5, "orig_bytes": 4096,
        "resp_bytes": 2048, "conn_state": "SF", "missed_bytes": 0, "history": "ShADadFf", "orig_pkts": 12,
        "orig_ip_bytes": 4920, "resp_pkts": 8, "resp_ip_bytes": 2864}


def write_bundle(directory: Path) -> str:
    """A tiny real tree model: BENIGN for port 443, DOS_DDOS for port 80."""
    from sklearn.ensemble import HistGradientBoostingClassifier

    directory.mkdir(parents=True)
    port = list(FEATURE_ORDER).index("dst_port")
    matrix = np.zeros((40, len(FEATURE_ORDER)), dtype=np.float32)
    matrix[:20, port], matrix[20:, port] = 443, 80
    model = HistGradientBoostingClassifier(max_iter=10, random_state=0).fit(matrix, [0] * 20 + [3] * 20)
    joblib.dump(model, directory / MODEL_FILE)
    (directory / "feature_order.json").write_text(json.dumps(list(FEATURE_ORDER)))
    (directory / "label_map.json").write_text(json.dumps(dict(enumerate(LABELS))))
    (directory / "feature_contract.json").write_text(json.dumps(
        {"feature_contract": CONTRACT_ID, "feature_order": list(FEATURE_ORDER)}))
    return hashlib.sha256((directory / MODEL_FILE).read_bytes()).hexdigest()


def v2_flow(flow_id: str, *, port: int = 443, warm: bool = True, degraded: bool = False, protocol: int = 6) -> dict:
    features = Extractor().process({**CONN, "id.resp_p": port})["features"]
    features["protocol"] = float(protocol)
    v1 = conn_record_to_flow({**CONN, "id.resp_p": port})["features"]
    v1["protocol"] = float(protocol)
    return {"flow_id": flow_id, "event_time": utcnow().isoformat(), "features": v1,
            "features_v2": features, "window_warm": warm, "window_degraded": degraded}


class ShadowSchemaTests(unittest.TestCase):
    def test_v2_fields_are_optional_but_travel_together(self):
        flow = v2_flow("a")
        FlowBatchRequest.model_validate({"source": "s", "flows": [{k: flow[k] for k in ("flow_id", "event_time", "features")}]})
        FlowBatchRequest.model_validate({"source": "s", "features_v2_contract": CONTRACT_ID, "flows": [flow]})
        with self.assertRaisesRegex(ValidationError, "features_v2_contract"):
            FlowBatchRequest.model_validate({"source": "s", "flows": [flow]})
        partial = {k: v for k, v in flow.items() if k != "window_degraded"}
        with self.assertRaisesRegex(ValidationError, "sent together"):
            FlowBatchRequest.model_validate({"source": "s", "features_v2_contract": CONTRACT_ID, "flows": [partial]})
        broken = {**flow, "features_v2": {**flow["features_v2"], "dst_port": float("nan")}}
        with self.assertRaises(ValidationError):
            FlowBatchRequest.model_validate({"source": "s", "features_v2_contract": CONTRACT_ID, "flows": [broken]})


class ShadowClassifierTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "candidate"
        self.sha = write_bundle(self.directory)

    def test_unpinned_or_mismatched_model_is_never_unpickled(self):
        for pinned in ("", "0" * 64):
            with self.subTest(pinned=pinned), patch("joblib.load") as load:
                classifier = ShadowClassifier(self.directory, pinned)
                with self.assertRaises(RuntimeError):
                    classifier.load()
                load.assert_not_called()
                self.assertFalse(classifier.loaded)

    def test_bundle_must_declare_the_v2_contract(self):
        (self.directory / "feature_contract.json").write_text(json.dumps({"feature_contract": "zeek-conn-v1"}))
        with self.assertRaisesRegex(RuntimeError, "not a zeek-conn-window-v2 bundle"):
            ShadowClassifier(self.directory, self.sha).load()

    def test_statuses_follow_window_and_protocol_flags(self):
        classifier = ShadowClassifier(self.directory, self.sha)
        classifier.load()
        self.assertEqual(classifier.model_id, f"candidate:{self.sha[:12]}")
        flows = [v2_flow("ok"), v2_flow("dos", port=80), v2_flow("cold", warm=False),
                 v2_flow("lossy", degraded=True, warm=False), v2_flow("icmp6", protocol=58),
                 {k: v for k, v in v2_flow("v1-only").items() if k == "flow_id" or k == "features"}]
        result = {p.flow_id: p for p in classifier.classify(CONTRACT_ID, flows)}
        self.assertNotIn("v1-only", result)
        self.assertEqual((result["ok"].predicted_label, result["ok"].validation_status), ("BENIGN", "classified"))
        self.assertEqual(result["dos"].predicted_label, "DOS_DDOS")
        self.assertEqual(result["cold"].validation_reason, "window_not_warm")
        self.assertEqual(result["lossy"].validation_reason, "window_degraded")
        self.assertEqual(result["icmp6"].validation_reason, "icmpv6_detection_not_validated")
        with self.assertRaisesRegex(ValueError, "does not match the shadow model"):
            classifier.classify("zeek-conn-v9", flows)
        missing = v2_flow("missing")
        del missing["features_v2"]["src_conns"]
        with self.assertRaisesRegex(ValueError, "feature order"):
            classifier.classify(CONTRACT_ID, [missing])


class OperationalV2ApiTests(unittest.TestCase):
    """v2 labels the flows it can judge; the rest are stored unvalidated with the reason."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        sha = write_bundle(root / "candidate")
        self.tree = ShadowClassifier(root / "candidate", sha)
        settings = replace(main.settings, db_path=root / "nids.sqlite3", ingest_token="test-token",
                           v2_model_dir=root / "candidate", v2_model_sha256=sha)
        self.enterContext(patch.object(main, "settings", settings))
        self.enterContext(patch.object(main, "tree", self.tree))
        self.enterContext(patch.object(main, "tree_runtime_error", None))
        self.client = self.enterContext(TestClient(main.app))
        self.headers = {"X-Ingest-Token": "test-token"}

    def post(self, flows, contract=CONTRACT_ID):
        payload = {"source": "zeek", "flows": flows}
        if contract:
            payload["features_v2_contract"] = contract
        return self.client.post("/api/internal/flows", json=payload, headers=self.headers)

    def model_ids(self):
        events = self.client.get("/api/internal/events", headers=self.headers).json()
        return {event["flow_id"]: event["model_id"] for event in events}

    def judged_and_undecided_flows(self):
        v1_only = {k: v for k, v in v2_flow("v1-only").items() if k in ("flow_id", "event_time", "features")}
        return [v2_flow("ok"), v2_flow("dos", port=80), v2_flow("cold", warm=False),
                v2_flow("lossy", warm=False, degraded=True), v2_flow("icmp6", protocol=58), v1_only]

    def test_v2_labels_judged_flows_and_undecided_flows_are_unvalidated(self):
        flows = self.judged_and_undecided_flows()
        response = self.post(flows)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["labels"], {"BENIGN": 1, "BOTNET": 0, "BRUTE_FORCE": 0, "DOS_DDOS": 1,
                                                     "OTHER_ATTACK": 0, "UNVALIDATED": 4})
        events = {e["flow_id"]: e for e in self.client.get("/api/internal/events", headers=self.headers).json()}
        self.assertEqual({fid: events[fid]["validation_reason"] for fid in ("cold", "lossy", "v1-only", "icmp6")},
                         {"cold": "window_not_warm", "lossy": "window_degraded", "v1-only": "no_v2_features",
                          "icmp6": "icmpv6_detection_not_validated"})
        self.assertEqual((events["cold"]["predicted_label"], events["cold"]["confidence"]), ("UNVALIDATED", 0.0))
        tree_id = self.tree.model_id
        self.assertEqual(self.model_ids(), {"ok": tree_id, "dos": tree_id, "icmp6": tree_id,
                                            "cold": None, "lossy": None, "v1-only": None})
        self.assertEqual(self.client.get("/api/internal/shadow/summary").status_code, 403)
        summary = self.client.get("/api/internal/shadow/summary", headers=self.headers).json()
        self.assertEqual(summary["operational_model_id"], tree_id)
        self.assertEqual(summary["operational_label_sources"], {tree_id: 3, "unlabeled": 3})
        self.assertEqual(summary["models"], {})  # Nothing runs in shadow any more.
        public = self.client.get("/api/public/summary").json()
        self.assertEqual(public["model_name"], "candidate")
        self.assertNotIn("shadow", json.dumps(public).lower())
        self.assertEqual(self.client.get("/healthz").json()["status"], "ok")
        # A replay is a duplicate whether or not the model labeled it.
        self.assertEqual(self.post(flows).json()["duplicates"], 6)

    def test_v2_payload_does_not_change_v1_identity(self):
        flow = v2_flow("same")
        self.assertEqual(self.post([flow]).status_code, 200)
        v1_only = {k: flow[k] for k in ("flow_id", "event_time", "features")}
        replay = self.post([v1_only], contract=None)
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertEqual(replay.json()["duplicates"], 1)

    def test_v2_only_labels_are_stored_and_summarized(self):
        prediction = ShadowPrediction("bf", "BRUTE_FORCE", 0.8, "classified", None)
        with patch.object(self.tree, "classify", return_value=[prediction]):
            response = self.post([v2_flow("bf")])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["labels"]["BRUTE_FORCE"], 1)
        self.assertEqual(self.client.get("/api/public/summary").json()["recent_counts"]["BRUTE_FORCE"], 1)

    def test_lone_unanswered_syn_alerts_are_relabeled_benign_and_recorded(self):
        syn = {**CONN, "conn_state": "S0", "history": "S", "orig_pkts": 1, "orig_ip_bytes": 60, "resp_pkts": 0,
               "resp_ip_bytes": 0, "orig_bytes": 0, "resp_bytes": 0, "duration": None}
        lone = {**v2_flow("lone"), "features_v2": Extractor().process(syn)["features"]}
        answered = v2_flow("answered")
        predictions = [ShadowPrediction("lone", "BOTNET", 1.0, "classified", None),
                       ShadowPrediction("answered", "BOTNET", 0.9, "classified", None)]
        # BOTNET alerting on, so this test isolates the lone-SYN rule (BOTNET demotion is tested separately).
        self.enterContext(patch.object(main, "settings", replace(main.settings, botnet_alerts="alert")))
        with patch.object(self.tree, "classify", return_value=predictions), \
                self.assertLogs("app.main", "WARNING") as logs:
            response = self.post([lone, answered])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual((response.json()["labels"]["BENIGN"], response.json()["labels"]["BOTNET"]), (1, 1))
        self.assertIn("Suppressed BOTNET (1.000) on lone unanswered SYN lone", logs.output[0])
        tree_id = self.tree.model_id
        self.assertEqual(self.model_ids(), {"lone": f"{tree_id}+lone-syn-rule", "answered": tree_id})
        summary = self.client.get("/api/internal/shadow/summary", headers=self.headers).json()
        self.assertEqual(summary["operational_label_sources"], {f"{tree_id}+lone-syn-rule": 1, tree_id: 1})
        # Disabled, the model's label stands.
        with patch.object(main, "settings", replace(main.settings, suppress_lone_unanswered_syn="false")), \
                patch.object(self.tree, "classify",
                             return_value=[ShadowPrediction("lone2", "BOTNET", 1.0, "classified", None)]):
            response = self.post([{**lone, "flow_id": "lone2"}])
        self.assertEqual(response.json()["labels"]["BOTNET"], 1)

    def test_lone_refused_attempt_alerts_are_relabeled_benign_and_recorded(self):
        rej = {**CONN, "conn_state": "REJ", "history": "Sr", "orig_pkts": 1, "orig_ip_bytes": 60, "resp_pkts": 1,
               "resp_ip_bytes": 40, "orig_bytes": 0, "resp_bytes": 0, "duration": 0.001}
        refused = {**v2_flow("refused"), "features_v2": Extractor().process(rej)["features"]}
        predictions = [ShadowPrediction("refused", "OTHER_ATTACK", 0.61, "classified", None),
                       ShadowPrediction("answered", "OTHER_ATTACK", 0.9, "classified", None)]
        with patch.object(self.tree, "classify", return_value=predictions), \
                self.assertLogs("app.main", "WARNING") as logs:
            response = self.post([refused, v2_flow("answered")])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual((response.json()["labels"]["BENIGN"], response.json()["labels"]["OTHER_ATTACK"]), (1, 1))
        self.assertIn("Suppressed OTHER_ATTACK (0.610) on lone refused attempt refused", logs.output[0])
        tree_id = self.tree.model_id
        self.assertEqual(self.model_ids(), {"refused": f"{tree_id}+refused-attempt-rule", "answered": tree_id})
        # Disabled, the model's label stands.
        with patch.object(main, "settings", replace(main.settings, suppress_refused_attempts="false")), \
                patch.object(self.tree, "classify",
                             return_value=[ShadowPrediction("refused2", "OTHER_ATTACK", 0.61, "classified", None)]):
            response = self.post([{**refused, "flow_id": "refused2"}])
        self.assertEqual(response.json()["labels"]["OTHER_ATTACK"], 1)

    def test_successful_ssh_login_alerts_are_relabeled_benign_and_recorded(self):
        predictions = [ShadowPrediction("login", "BRUTE_FORCE", 0.99, "classified", None),
                       ShadowPrediction("guess", "BRUTE_FORCE", 0.95, "classified", None),
                       ShadowPrediction("unknown", "BRUTE_FORCE", 0.95, "classified", None)]
        flows = [{**v2_flow("login"), "ssh_auth_success": True}, {**v2_flow("guess"), "ssh_auth_success": False},
                 v2_flow("unknown")]
        with patch.object(self.tree, "classify", return_value=predictions), \
                self.assertLogs("app.main", "WARNING") as logs:
            response = self.post(flows)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual((response.json()["labels"]["BENIGN"], response.json()["labels"]["BRUTE_FORCE"]), (1, 2))
        self.assertIn("Suppressed BRUTE_FORCE (0.990) on successful SSH login login", logs.output[0])
        tree_id = self.tree.model_id
        self.assertEqual(self.model_ids(), {"login": f"{tree_id}+ssh-auth-rule", "guess": tree_id,
                                            "unknown": tree_id})
        # Disabled, the model's label stands.
        with patch.object(main, "settings", replace(main.settings, suppress_authenticated_ssh="false")), \
                patch.object(self.tree, "classify",
                             return_value=[ShadowPrediction("login2", "BRUTE_FORCE", 0.99, "classified", None)]):
            response = self.post([{**flows[0], "flow_id": "login2"}])
        self.assertEqual(response.json()["labels"]["BRUTE_FORCE"], 1)

    def test_repeated_failed_ssh_logins_are_raised_to_brute_force_on_any_port(self):
        # As on the baseline-v3 S2 drill: sshd on 2222, the model calls every guess BENIGN.
        flows = [{**v2_flow(f"g{n}", port=2222), "ssh_failed_logins_from_source": n} for n in (1, 2, 3, 4)]
        flows += [{**v2_flow("won", port=2222), "ssh_auth_success": True, "ssh_failed_logins_from_source": 4},
                  {**v2_flow("operator"), "ssh_auth_success": True},
                  {**v2_flow("typo"), "ssh_auth_success": True, "ssh_failed_logins_from_source": 1},
                  {**v2_flow("cold", warm=False), "ssh_failed_logins_from_source": 9}]
        labels = {"g1": "BENIGN", "g2": "BENIGN", "g3": "BENIGN", "g4": "BRUTE_FORCE", "won": "BENIGN",
                  "operator": "BRUTE_FORCE", "typo": "BENIGN"}
        predictions = [ShadowPrediction(fid, label, 0.9, "classified", None) for fid, label in labels.items()]
        with patch.object(self.tree, "classify", return_value=predictions), \
                self.assertLogs("app.main", "WARNING") as logs:
            response = self.post(flows)
        self.assertEqual(response.status_code, 200, response.text)
        events = {e["flow_id"]: e for e in self.client.get("/api/internal/events", headers=self.headers).json()}
        self.assertEqual({fid: events[fid]["predicted_label"] for fid in events},
                         {"g1": "BENIGN", "g2": "BENIGN", "g3": "BRUTE_FORCE", "g4": "BRUTE_FORCE",
                          "won": "BRUTE_FORCE", "operator": "BENIGN", "typo": "BENIGN", "cold": "UNVALIDATED"})
        tree_id = self.tree.model_id
        self.assertEqual(self.model_ids(), {
            "g1": tree_id, "g2": tree_id, "g3": f"{tree_id}+ssh-failed-auth-rule",
            "g4": tree_id,  # The model already said BRUTE_FORCE; nothing changed.
            "won": f"{tree_id}+ssh-guess-success-rule", "operator": f"{tree_id}+ssh-auth-rule", "typo": tree_id,
            "cold": None})
        self.assertEqual(events["g3"]["confidence"], 1.0)
        self.assertTrue(any("Raised BRUTE_FORCE over BENIGN (0.900) on 3 failed SSH logins" in line
                            for line in logs.output))
        # Off, the model's labels stand and every successful login is cleared again.
        replay = [{**flow, "flow_id": f"off-{flow['flow_id']}"} for flow in flows if flow["flow_id"] in ("g3", "won")]
        off = [ShadowPrediction("off-g3", "BENIGN", 0.9, "classified", None),
               ShadowPrediction("off-won", "BRUTE_FORCE", 0.9, "classified", None)]
        with patch.object(main, "settings", replace(main.settings, ssh_failed_auth_threshold=0)), \
                patch.object(self.tree, "classify", return_value=off), self.assertLogs("app.main", "WARNING"):
            response = self.post(replay)
        self.assertEqual(response.json()["labels"]["BENIGN"], 2)

    def test_failed_login_count_is_validated(self):
        flow = v2_flow("x")
        for bad in (0, -1, 1_000_001, "three", 2.5):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                FlowBatchRequest.model_validate({"source": "s", "features_v2_contract": CONTRACT_ID,
                                                 "flows": [{**flow, "ssh_failed_logins_from_source": bad}]})

    def test_botnet_predictions_are_unvalidated_and_lone_syns_still_benign(self):
        syn = {**CONN, "conn_state": "S0", "history": "S", "orig_pkts": 1, "orig_ip_bytes": 60, "resp_pkts": 0,
               "resp_ip_bytes": 0, "orig_bytes": 0, "resp_bytes": 0, "duration": None}
        lone = {**v2_flow("lone"), "features_v2": Extractor().process(syn)["features"]}
        predictions = [ShadowPrediction("lone", "BOTNET", 1.0, "classified", None),
                       ShadowPrediction("poll", "BOTNET", 0.97, "classified", None),
                       ShadowPrediction("bf", "BRUTE_FORCE", 0.9, "classified", None)]
        with patch.object(self.tree, "classify", return_value=predictions), self.assertLogs("app.main", "WARNING"):
            response = self.post([lone, v2_flow("poll"), v2_flow("bf")])
        self.assertEqual(response.status_code, 200, response.text)
        labels = response.json()["labels"]
        self.assertEqual((labels["BENIGN"], labels["BOTNET"], labels["BRUTE_FORCE"], labels["UNVALIDATED"]),
                         (1, 0, 1, 1))
        events = {e["flow_id"]: e for e in self.client.get("/api/internal/events", headers=self.headers).json()}
        poll = events["poll"]
        self.assertEqual((poll["predicted_label"], poll["validation_status"], poll["validation_reason"],
                          poll["model_id"]),
                         ("BOTNET", "unvalidated", "botnet_detection_not_validated", self.tree.model_id))
        self.assertEqual(events["lone"]["model_id"], f"{self.tree.model_id}+lone-syn-rule")
        # With BOTNET alerting configured, the label counts as an attack again.
        with patch.object(main, "settings", replace(main.settings, botnet_alerts="alert")), \
                patch.object(self.tree, "classify",
                             return_value=[ShadowPrediction("poll2", "BOTNET", 0.97, "classified", None)]):
            self.assertEqual(self.post([v2_flow("poll2")]).json()["labels"]["BOTNET"], 1)

    def test_routine_icmpv6_is_benign_by_rule_and_the_rest_stays_unvalidated(self):
        ns = {"ts": 1794894552.5, "uid": "Cns", "id.orig_h": "2600:1700:38c0:a2e0::1", "id.orig_p": 135,
              "id.resp_h": "ff02::1:ff00:577", "id.resp_p": 136, "proto": "icmp", "conn_state": "OTH",
              "missed_bytes": 0, "history": "", "orig_pkts": 1, "orig_ip_bytes": 72, "resp_pkts": 0,
              "resp_ip_bytes": 0, "ip_proto": 58}

        def flow(flow_id, **change):
            record = {**ns, **change}
            return {"flow_id": flow_id, "event_time": utcnow().isoformat(),
                    "features": conn_record_to_flow(record)["features"],
                    "features_v2": Extractor().process(record)["features"], "window_warm": True,
                    "window_degraded": False}

        def icmpv6(flow_id, label="BENIGN"):
            return ShadowPrediction(flow_id, label, 0.99, "unvalidated", "icmpv6_detection_not_validated")

        flows = [flow("ns"), flow("ra", **{"id.orig_p": 134, "id.resp_p": 0}), flow("odd"), v2_flow("ok")]
        predictions = [icmpv6("ns"), icmpv6("ra"), icmpv6("odd", "DOS_DDOS"),
                       ShadowPrediction("ok", "BENIGN", 0.9, "classified", None)]
        with patch.object(self.tree, "classify", return_value=predictions):
            response = self.post(flows)
        self.assertEqual(response.status_code, 200, response.text)
        labels = response.json()["labels"]
        self.assertEqual((labels["BENIGN"], labels["DOS_DDOS"], labels["UNVALIDATED"]), (2, 0, 2))
        events = {e["flow_id"]: e for e in self.client.get("/api/internal/events", headers=self.headers).json()}
        tree_id = self.tree.model_id
        self.assertEqual((events["ns"]["predicted_label"], events["ns"]["validation_status"],
                          events["ns"]["validation_reason"], events["ns"]["model_id"]),
                         ("BENIGN", "classified", None, f"{tree_id}+icmpv6-rule"))
        # A router advertisement, and ICMPv6 that v2 does not call BENIGN, are not cleared.
        for flow_id in ("ra", "odd"):
            self.assertEqual((events[flow_id]["validation_status"], events[flow_id]["validation_reason"],
                              events[flow_id]["model_id"]),
                             ("unvalidated", "icmpv6_detection_not_validated", tree_id))
        self.assertEqual(events["odd"]["predicted_label"], "DOS_DDOS")  # Kept for reference, not counted.
        summary = self.client.get("/api/internal/shadow/summary", headers=self.headers).json()
        self.assertEqual(summary["operational_label_sources"], {f"{tree_id}+icmpv6-rule": 1, tree_id: 3})
        public = self.client.get("/api/public/summary").json()
        self.assertEqual(public["recent_counts"]["UNVALIDATED"], 2)
        self.assertEqual(public["recent_unvalidated_reasons"], {"icmpv6_detection_not_validated": 2})
        self.assertEqual(public["history_unvalidated_reasons"], {"icmpv6_detection_not_validated": 2})
        # Disabled, every ICMPv6 flow stays unvalidated.
        with patch.object(main, "settings", replace(main.settings, validate_routine_icmpv6="false")),                 patch.object(self.tree, "classify", return_value=[icmpv6("ns2")]):
            response = self.post([flow("ns2", uid="Cns2")])
        self.assertEqual(response.json()["labels"]["UNVALIDATED"], 1)

    def test_v2_failure_stores_unvalidated_and_degrades_health_but_not_readiness(self):
        with patch.object(self.tree, "classify", side_effect=RuntimeError("model crashed")):
            response = self.post([v2_flow("a"), v2_flow("b", port=80)])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual((response.json()["labels"]["OTHER_ATTACK"], response.json()["labels"]["UNVALIDATED"]), (0, 2))
        self.assertEqual(set(self.model_ids().values()), {None})
        health = self.client.get("/healthz").json()
        self.assertEqual(health["status"], "degraded")
        self.assertTrue(any("stored as unvalidated" in warning for warning in health["warnings"]))
        self.assertEqual(self.client.get("/readyz").status_code, 200)
        public = self.client.get("/api/public/summary").json()
        self.assertTrue(any("stored as unvalidated" in warning for warning in public["warnings"]))
        summary = self.client.get("/api/internal/shadow/summary", headers=self.headers).json()
        self.assertEqual(summary["models"], {})  # Nothing to compare when v2 labeled nothing.
        # The next good batch restores v2 labels and health.
        self.assertEqual(self.post([v2_flow("c")]).json()["labels"]["BENIGN"], 1)
        self.assertEqual(self.client.get("/healthz").json()["status"], "ok")

    def test_wrong_contract_is_stored_unvalidated(self):
        response = self.post([v2_flow("x")], contract="zeek-conn-v9")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["labels"]["UNVALIDATED"], 1)
        self.assertEqual(self.model_ids(), {"x": None})
        self.assertEqual(self.client.get("/healthz").json()["status"], "degraded")

    def test_unloadable_v2_bundle_keeps_ingesting_as_unvalidated(self):
        with patch.object(self.tree, "_model", None), patch.object(self.tree, "_expected_sha256", "0" * 64):
            self.assertEqual(self.client.get("/healthz").json()["status"], "degraded")
            self.assertEqual(self.post([v2_flow("a")]).json()["labels"]["UNVALIDATED"], 1)
        self.assertEqual(self.model_ids(), {"a": None})


class ExporterShadowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.log = self.root / "conn.log"
        self.log.write_text("".join(json.dumps({**CONN, "uid": f"C{i}", "ts": CONN["ts"] + i * 40}) + "\n"
                                    for i in range(3)) + json.dumps({**CONN, "uid": "Cvx", "proto": "udp",
                                                                     "id.resp_p": 8472}) + "\n")

    def export(self, stream, send):
        with patch("sensor.zeek_to_cicids.send_payload", side_effect=send):
            return export_log_once(log_path=self.log, endpoint="http://nids/api/internal/flows",
                                   state_file=self.root / "state.json", source_name="zeek-a", token="t",
                                   batch_size=100, features_v2=stream)

    def test_flows_carry_window_features_and_carriers_stay_v1_only(self):
        sent = []

        def send(endpoint, token, source, flows):
            sent.extend(flows)
            return {"source": source, "received": len(flows), "inserted": len(flows), "duplicates": 0,
                    "flow_ids": [f["flow_id"] for f in flows]}

        self.assertEqual(self.export(FeatureV2Stream(), send), 4)
        self.assertEqual([f["features_v2"]["src_conns"] for f in sent[:3]], [1, 2, 2])
        # Records end at +1.5 s, +41.5 s and +81.5 s: only the third is 60 s past the first.
        self.assertEqual([f["window_warm"] for f in sent[:3]], [False, False, True])
        self.assertNotIn("features_v2", sent[3])  # VXLAN carrier: operational v1 flow only.

    def test_lines_are_fed_to_the_window_once(self):
        stream = FeatureV2Stream()
        record = json.loads(self.log.read_text().splitlines()[0])
        self.assertIsNotNone(stream.process("file-a", 100, record))
        self.assertIsNone(stream.process("file-a", 100, record))
        self.assertEqual(stream.process("file-b", 100, record)["features"]["src_conns"], 2)

    def test_server_without_shadow_support_keeps_every_v1_flow(self):
        attempts = []

        def old_server(endpoint, token, source, flows):
            attempts.append(flows)
            if any("features_v2" in flow for flow in flows):
                raise error.HTTPError(endpoint, 422, "Unprocessable", {}, None)
            return {"source": source, "received": len(flows), "inserted": len(flows), "duplicates": 0,
                    "flow_ids": [f["flow_id"] for f in flows]}

        self.assertEqual(self.export(FeatureV2Stream(), old_server), 4)
        self.assertEqual(len(attempts), 2)
        self.assertFalse((self.root / "state.json.quarantine.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
