"""SSH login flag: the converter marks flows whose SSH login Zeek saw succeed, and older servers still get flows."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib import error

from app.schemas import FlowBatchRequest
from sensor.ssh_auth import FAILURES_FIELD, FIELD, SshAuthIndex, login_result, successful_login_uid
from sensor.zeek_to_cicids import deliver, export_log_once

# Shaped like the live 2026-11-25 operator session (Windows OpenSSH to the control plane).
CONN = {"ts": 1795641083.201661, "uid": "Clogin", "id.orig_h": "2600:1700:38c0:a2e0:4c56:e477:8609:7b98",
        "id.orig_p": 54725, "id.resp_h": "2600:1700:38c0:a2e0::524", "id.resp_p": 22, "proto": "tcp",
        "service": "ssh", "duration": 18.03, "orig_bytes": 3645, "resp_bytes": 12698, "conn_state": "RSTO",
        "missed_bytes": 0, "history": "ShADadR", "orig_pkts": 25, "orig_ip_bytes": 5157, "resp_pkts": 32,
        "resp_ip_bytes": 14630}
SSH = {"ts": 1795641083.206774, "uid": "Clogin", "id.orig_h": CONN["id.orig_h"], "id.orig_p": 54725,
       "id.resp_h": CONN["id.resp_h"], "id.resp_p": 22, "version": 2, "auth_success": True, "auth_attempts": 3,
       "client": "SSH-2.0-OpenSSH_for_Windows_9.5"}


def acknowledge(endpoint, token, source, flows):
    return {"source": source, "received": len(flows), "inserted": len(flows), "duplicates": 0,
            "flow_ids": [flow["flow_id"] for flow in flows]}


class SshAuthIndexTests(unittest.TestCase):
    def test_only_successful_logins_are_indexed(self):
        self.assertEqual(successful_login_uid(SSH), "Clogin")
        for change in ({"auth_success": False}, {"auth_success": None}, {"auth_success": "T"}, {"uid": ""}):
            with self.subTest(change=change):
                self.assertIsNone(successful_login_uid({**SSH, **change}))
        without = dict(SSH)
        del without["auth_success"]  # Zeek leaves it out when it cannot tell (most guessing sessions).
        self.assertIsNone(successful_login_uid(without))

    def test_index_keeps_the_newest_uids(self):
        index = SshAuthIndex(max_entries=2)
        for uid in ("a", "b", "c"):
            index.add(uid)
        self.assertEqual((len(index), "a" in index, "c" in index), (2, False, True))
        with self.assertRaises(ValueError):
            SshAuthIndex(max_entries=0)


class ConverterTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.index = SshAuthIndex()

    def write(self, name, *records):
        (self.dir / name).write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    def export_ssh(self):
        return export_log_once(log_path=self.dir / "ssh.log", endpoint="ssh-auth-index",
                               state_file=self.dir / "state.json.ssh", source_name="zeek", token="",
                               batch_size=100, convert=successful_login_uid, send=self.index.deliver)

    def export_conn(self):
        with patch("sensor.zeek_to_cicids.send_payload", side_effect=acknowledge) as send:
            export_log_once(log_path=self.dir / "conn.log", endpoint="http://nids/api/internal/flows",
                            state_file=self.dir / "state.json", source_name="zeek", token="t", batch_size=100,
                            annotate=self.index.annotate)
        return [flow for call in send.call_args_list for flow in call.args[3]]

    def test_flows_of_successful_logins_carry_the_flag_and_pass_the_ingest_schema(self):
        self.write("ssh.log", SSH, {**SSH, "uid": "Cguess", "auth_success": False, "auth_attempts": 4})
        self.write("conn.log", CONN, {**CONN, "uid": "Cguess"}, {**CONN, "uid": "Cother", "id.resp_p": 443})
        self.assertEqual(self.export_ssh(), 1)
        flows = self.export_conn()
        self.assertEqual({f["flow_id"].split(":")[0]: f.get(FIELD) for f in flows},
                         {"Clogin": True, "Cguess": None, "Cother": None})
        batch = FlowBatchRequest.model_validate({"source": "zeek", "flows": flows})
        self.assertEqual([f.ssh_auth_success for f in batch.flows], [True, None, None])

    def test_a_login_not_yet_indexed_is_sent_without_the_flag(self):
        self.write("ssh.log")
        self.write("conn.log", CONN)
        self.export_ssh()
        self.assertNotIn(FIELD, self.export_conn()[0])

    def test_an_older_server_gets_the_flows_without_the_flag(self):
        flows = [{"flow_id": "Clogin:t", FIELD: True}, {"flow_id": "Cother:t"}]
        seen = []

        def server(endpoint, token, source, batch):
            seen.append([dict(f) for f in batch])
            if any(FIELD in f for f in batch):
                raise error.HTTPError(endpoint, 422, "extra field", {}, io.BytesIO(b"{}"))
            return acknowledge(endpoint, token, source, batch)

        with patch("sensor.zeek_to_cicids.send_payload", side_effect=server):
            self.assertEqual(deliver("http://nids", "t", "zeek", flows, self.dir / "state.json"), 2)
        self.assertEqual(seen[-1], [{"flow_id": "Clogin:t"}, {"flow_id": "Cother:t"}])
        self.assertFalse((self.dir / "state.json.quarantine.jsonl").exists())


class FailedLoginCountTests(unittest.TestCase):
    """Failed logins per source, for the port-independent SSH guessing rule (app/alert_rules.py)."""

    def test_login_result_keeps_only_decided_well_formed_records(self):
        self.assertEqual(login_result(SSH), {"uid": "Clogin", "success": True, "source": SSH["id.orig_h"],
                                             "ts": SSH["ts"]})
        self.assertFalse(login_result({**SSH, "auth_success": False})["success"])
        for change in ({"auth_success": None}, {"auth_success": "F"}, {"uid": ""}, {"id.orig_h": None},
                       {"ts": float("nan")}, {"ts": True}, {"ts": "1"}):
            with self.subTest(change=change):
                self.assertIsNone(login_result({**SSH, **change}))
        undecided = dict(SSH)
        del undecided["auth_success"]
        self.assertIsNone(login_result(undecided))

    def test_failures_count_per_source_in_the_trailing_window(self):
        index = SshAuthIndex(window_s=600)
        for n, ts in enumerate((0, 10, 20)):
            index.add_result(f"g{n}", False, "attacker", ts)
        index.add_result("other", False, "someone-else", 21)
        index.add_result("late", False, "attacker", 615)  # g0 (ts 0) and g1 (ts 10) fell out of the window.
        index.add_result("won", True, "attacker", 616)
        index.add_result("operator", True, "desktop", 617)
        flows = {uid: {} for uid in ("g0", "g1", "g2", "other", "late", "won", "operator")}
        for uid, flow in flows.items():
            index.annotate({"uid": uid}, flow)
        self.assertEqual({uid: flow.get(FAILURES_FIELD) for uid, flow in flows.items()},
                         {"g0": 1, "g1": 2, "g2": 3, "other": 1, "late": 2, "won": 2, "operator": None})
        self.assertEqual((flows["won"].get(FIELD), flows["late"].get(FIELD), flows["operator"].get(FIELD)),
                         (True, None, True))

    def test_source_history_is_bounded(self):
        index = SshAuthIndex(max_sources=2)
        for source in ("a", "b", "c"):
            index.add_result(f"u{source}", False, source, 0)
        index.add_result("again", False, "a", 1)  # "a" was evicted, so its count starts over.
        flow = {}
        index.annotate({"uid": "again"}, flow)
        self.assertEqual(flow[FAILURES_FIELD], 1)
        with self.assertRaises(ValueError):
            SshAuthIndex(window_s=0)

    def test_converter_sends_counts_that_pass_the_ingest_schema(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        guesses = [{**SSH, "uid": f"Cg{n}", "ts": SSH["ts"] + n, "auth_success": False, "auth_attempts": 1,
                    "id.resp_p": 2222} for n in range(3)]
        (directory / "ssh.log").write_text("".join(json.dumps(r) + "\n" for r in guesses), encoding="utf-8")
        (directory / "conn.log").write_text("".join(
            json.dumps({**CONN, "uid": g["uid"], "id.resp_p": 2222}) + "\n" for g in guesses), encoding="utf-8")
        index = SshAuthIndex()
        export_log_once(log_path=directory / "ssh.log", endpoint="ssh-auth-index",
                        state_file=directory / "state.json.ssh", source_name="zeek", token="", batch_size=100,
                        convert=login_result, send=index.deliver)
        with patch("sensor.zeek_to_cicids.send_payload", side_effect=acknowledge) as send:
            export_log_once(log_path=directory / "conn.log", endpoint="http://nids/api/internal/flows",
                            state_file=directory / "state.json", source_name="zeek", token="t", batch_size=100,
                            annotate=index.annotate)
        flows = [flow for call in send.call_args_list for flow in call.args[3]]
        self.assertEqual([f.get(FAILURES_FIELD) for f in flows], [1, 2, 3])
        batch = FlowBatchRequest.model_validate({"source": "zeek", "flows": flows})
        self.assertEqual([f.ssh_failed_logins_from_source for f in batch.flows], [1, 2, 3])

    def test_an_older_server_gets_the_flows_without_the_count(self):
        flows = [{"flow_id": "Cg:t", FAILURES_FIELD: 4}, {"flow_id": "Cw:t", FIELD: True, FAILURES_FIELD: 4}]
        seen = []

        def server(endpoint, token, source, batch):
            seen.append([dict(f) for f in batch])
            if any(FAILURES_FIELD in f for f in batch):
                raise error.HTTPError(endpoint, 422, "extra field", {}, io.BytesIO(b"{}"))
            return acknowledge(endpoint, token, source, batch)

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        with patch("sensor.zeek_to_cicids.send_payload", side_effect=server):
            self.assertEqual(deliver("http://nids", "t", "zeek", flows, Path(temp.name) / "state.json"), 2)
        self.assertEqual(seen[-1], [{"flow_id": "Cg:t"}, {"flow_id": "Cw:t"}])


if __name__ == "__main__":
    unittest.main()
