"""SSH login results from Zeek ssh.log, attached to conn.log flows by the same converter process.

The flow model sees connection sizes and counts, not whether a login worked, so a burst of the operator's own
logins looks like password guessing to it: live, a handful of key-authenticated sessions to the control plane
within a minute raised BRUTE_FORCE, and those that ended in a reset raised DOS_DDOS. Zeek's SSH analyzer infers
the result from the encrypted exchange and sets `auth_success`. It was true for 139 of the 140 live sessions from
2026-11-12 to 11-25 (all the operator's) and for none of the ~96,000 guessing sessions in the training data
(the homelab hydra drills and the CIC-IDS2017/2018 patator runs: false or undetermined).

The model also cannot see SSH guessing on a port other than 22: every BRUTE_FORCE training row is on port 22,
and on the baseline-v3 reserved drill (sshd on 2222) both baseline-v2 and the v3 candidate labeled all 370
guessing connections BENIGN. Zeek finds SSH by protocol on any port, and every one of those connections had
`auth_success: false`, while the live development windows (2026-11-20..12-07) had no failed login at all. So the
index also counts failed logins per source: a flow whose login failed, or a login that succeeded after failures,
carries `ssh_failed_logins_from_source`, the failed logins from that source in the trailing FAILURE_WINDOW_S by
ssh.log time (the failed one itself included). The app turns enough of them into BRUTE_FORCE (app/alert_rules.py).

The converter reads new ssh.log lines into a bounded in-memory index before each conn.log pass. Zeek writes the
ssh.log line when the login result is known, before the connection ends and its conn.log line is written. A line
that is not on disk yet only means no flag, so the flow is judged as before; the failure is never silent
suppression.
"""
from __future__ import annotations

from collections import OrderedDict, deque
import math
from pathlib import Path
from typing import Any

FIELD = "ssh_auth_success"
FAILURES_FIELD = "ssh_failed_logins_from_source"
FIELDS = (FIELD, FAILURES_FIELD)
MAX_ENTRIES = 50_000  # Far above the ~10 SSH sessions a day seen live; old uids fall out first.
MAX_SOURCES = 10_000  # Sources with failure history; the stalest falls out first.
MAX_FAILURES_PER_SOURCE = 10_000  # Recent failure times kept per source; counts saturate here.
FAILURE_WINDOW_S = 600.0


class SshAuthIndex:
    """Login results by Zeek uid, newest last, capped at max_entries; failed-login times per source."""

    def __init__(self, max_entries: int = MAX_ENTRIES, max_sources: int = MAX_SOURCES,
                 window_s: float = FAILURE_WINDOW_S) -> None:
        if max_entries < 1 or max_sources < 1:
            raise ValueError("max_entries and max_sources must be positive.")
        if window_s <= 0:
            raise ValueError("window_s must be positive.")
        self.max_entries = max_entries
        self.max_sources = max_sources
        self.window_s = window_s
        self._results: OrderedDict[str, tuple[bool, int]] = OrderedDict()
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()

    def __contains__(self, uid: object) -> bool:
        return uid in self._results

    def __len__(self) -> int:
        return len(self._results)

    def _remember(self, uid: str, result: tuple[bool, int]) -> None:
        self._results[uid] = result
        self._results.move_to_end(uid)
        while len(self._results) > self.max_entries:
            self._results.popitem(last=False)

    def add(self, uid: str) -> None:
        """Index a successful login with no failure history (the original, success-only form)."""
        self._remember(uid, (True, 0))

    def add_result(self, uid: str, success: bool, source: str, ts: float) -> None:
        """Index one login result; failures also count toward their source's trailing window."""
        times = self._failures.get(source)
        if times is not None:
            while times and times[0] < ts - self.window_s:
                times.popleft()
        if success:
            self._remember(uid, (True, len(times) if times else 0))
            return
        if times is None:
            times = self._failures[source] = deque(maxlen=MAX_FAILURES_PER_SOURCE)
            while len(self._failures) > self.max_sources:
                self._failures.popitem(last=False)
        self._failures.move_to_end(source)
        times.append(ts)
        self._remember(uid, (False, len(times)))

    def deliver(self, endpoint: str, token: str, source: str, events: list, state_file: Path) -> int:
        """deliver()-shaped sink for export_log_once: index the batch instead of posting it."""
        for event in events:
            if isinstance(event, str):
                self.add(event)
            else:
                self.add_result(event["uid"], event["success"], event["source"], event["ts"])
        return len(events)

    def annotate(self, record: dict[str, Any], flow: dict[str, Any]) -> None:
        """Mark a conn.log flow with its SSH login result and, when there were any, its source's failures."""
        result = self._results.get(record.get("uid"))
        if result is None:
            return
        success, failures = result
        if success:
            flow[FIELD] = True
        if failures:
            flow[FAILURES_FIELD] = failures


def successful_login_uid(record: dict[str, Any]) -> str | None:
    """The uid of an ssh.log record whose login Zeek saw succeed, else None."""
    uid = record.get("uid")
    if record.get("auth_success") is True and isinstance(uid, str) and uid and len(uid) <= 160:
        return uid
    return None


def login_result(record: dict[str, Any]) -> dict[str, Any] | None:
    """An ssh.log record's login result for SshAuthIndex.deliver, or None when Zeek could not tell."""
    uid, source, ts, success = (record.get("uid"), record.get("id.orig_h"), record.get("ts"),
                                record.get("auth_success"))
    if (success not in (True, False) or not isinstance(uid, str) or not uid or len(uid) > 160
            or not isinstance(source, str) or not source or isinstance(ts, bool)
            or not isinstance(ts, (int, float)) or not math.isfinite(ts)):
        return None
    return {"uid": uid, "success": success, "source": source, "ts": float(ts)}
