"""Cluster-drill labeler: sshd log parsing and the source-port join under port reuse."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools.label_cluster_drill import join_sshd, parse_sshd, reached_sshd

ATK, VIC = "10.42.2.89", "10.42.0.237"

# S1 attempt 5: C0a's correct login on port 36624, then C2-1s hydra reused 36624 for a failed attempt.
SSHD_LOG = """\
Server listening on 0.0.0.0 port 22.
Connection from 10.42.2.89 port 36624 on 10.42.0.237 port 22 rdomain ""
Accepted password for drill from 10.42.2.89 port 36624 ssh2
Disconnected from user drill 10.42.2.89 port 36624
Connection from 10.42.2.89 port 50000 on 10.42.0.237 port 22 rdomain ""
Failed password for drill from 10.42.2.89 port 50000 ssh2
Failed password for drill from 10.42.2.89 port 50000 ssh2
Connection from 10.42.2.89 port 36624 on 10.42.0.237 port 22 rdomain ""
Failed password for drill from 10.42.2.89 port 36624 ssh2
Failed password for drill from 10.42.2.89 port 36624 ssh2
"""


def conn(uid, ts, port, history="ShADadFf"):
    return {"uid": uid, "ts": ts, "proto": "tcp", "id.orig_h": ATK, "id.orig_p": port, "id.resp_h": VIC,
            "id.resp_p": 22, "history": history}


class SshdJoinTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.log = Path(self.temporary.name) / "sshd.log"
        self.log.write_text(SSHD_LOG, encoding="utf-8")

    def test_each_connection_line_starts_a_session(self):
        sessions = parse_sshd(self.log)
        self.assertEqual([(s["accepted"], s["failed"]) for s in sessions[36624]], [(True, 0), (False, 2)])
        self.assertEqual([(s["accepted"], s["failed"]) for s in sessions[50000]], [(False, 2)])

    def test_reused_port_pairs_by_order(self):
        conns = [conn("late", 2000.0, 36624), conn("c0a", 100.0, 36624), conn("guess", 500.0, 50000)]
        joined, mismatched = join_sshd(conns, parse_sshd(self.log), ATK, VIC, 22)
        self.assertEqual(mismatched, [])
        self.assertTrue(joined["c0a"]["accepted"])
        self.assertEqual(joined["c0a"]["failed"], 0)
        self.assertFalse(joined["late"]["accepted"])
        self.assertEqual(joined["late"]["failed"], 2)
        self.assertEqual(joined["guess"]["failed"], 2)

    def test_syn_scan_probe_does_not_consume_a_session(self):
        self.assertFalse(reached_sshd({"history": "ShR"}))
        conns = [conn("probe", 50.0, 36624, history="ShR"), conn("c0a", 100.0, 36624),
                 conn("late", 2000.0, 36624), conn("guess", 500.0, 50000)]
        joined, mismatched = join_sshd(conns, parse_sshd(self.log), ATK, VIC, 22)
        self.assertEqual(mismatched, [])
        self.assertNotIn("probe", joined)
        self.assertTrue(joined["c0a"]["accepted"])

    def test_count_mismatch_leaves_port_unjoined(self):
        conns = [conn("only", 100.0, 36624)]  # Two sshd sessions on 36624, one connection: ambiguous.
        joined, mismatched = join_sshd(conns, parse_sshd(self.log), ATK, VIC, 22)
        self.assertIn(36624, mismatched)
        self.assertNotIn("only", joined)


if __name__ == "__main__":
    unittest.main()
