"""Label an in-cluster drill session (S1/S2) from its sealed evidence, for baseline-v3 part 2.

The drill supervisor (data/lab-tools/cluster-drill-v1.py) seals a run directory with a journal of UTC block
windows and pod IPs, plus protocol evidence (nmap XML, the victim sshd log, hydra output, the nginx access log,
iodine logs, the desktop H-burst journal). The live sensor's Zeek recorded the same traffic; it is banked into a
window with tools/label_live_benign.py `assemble`. This tool joins the two and writes one attack/benign label per
connection, following the frozen pre-registration §6 exactly. Labels come from evidence and journal windows, never
from model predictions.

Per §6, a connection is only labeled when it is fully inside its journaled block, uses the journal's exact pod
IPs (or, for the H bursts, the desktop/control-plane addresses the burst journal recorded), and has
`missed_bytes == 0`; the tier is `journal-protocol-reviewed`. Anything ambiguous stays unlabeled and is counted.
Outer VXLAN carriers are skipped (the sensor decodes the inner flow). `label` is dry-run on S1 and frozen before
S2 is opened; it never runs a model.

  python label_cluster_drill.py --session <run dir> --window <assembled window> --output <new dir>
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
from sensor.zeek_features_v2 import is_tunnel_carrier  # noqa: E402
from tools.label_homelab_benign import read_log  # noqa: E402
from tools.training_data import sha256, write_json  # noqa: E402

LABEL_TIER = "journal-protocol-reviewed"
POD_CIDR = "10.42.0.0/16"  # The pod network the attacker and victim live on.
TUNNEL_DOMAIN = "t.drill.test"
DRILL_USER = "drill"
# conn_state values consistent with a SYN probe that never completed a data exchange (nmap -sS).
SCAN_PROBE_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"})
ESTABLISHED = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
# Each attack subtype's class, and whether it is a gated detection target (reported-only ones are marked False).
SUBTYPE_LABEL = {
    "scan_syn": "OTHER_ATTACK", "scan_service": "OTHER_ATTACK", "ping_sweep": "OTHER_ATTACK",
    "ssh_guess_fast": "BRUTE_FORCE", "ssh_guess_1s": "BRUTE_FORCE", "ssh_guess_10s": "BRUTE_FORCE",
    "ssh_guess_success": "BRUTE_FORCE", "http_basic_guess": "BRUTE_FORCE",
    "dns_tunnel": "OTHER_ATTACK", "syn_burst": "DOS_DDOS",
    "benign_http": "BENIGN", "benign_ssh_login": "BENIGN", "benign_apt": "BENIGN", "ssh_burst": "BENIGN",
}


def ts(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def in_cidr(address: str, cidr: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(cidr)
    except ValueError:
        return False


def verify_session(session: Path) -> dict:
    """Recompute every sealed file's hash against the session manifest; refuse on any mismatch."""
    manifest = json.loads((session / "session-manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != "cluster-drill-v1":
        raise ValueError("session-manifest.json is not a cluster-drill-v1 manifest.")
    for rel, expected in manifest["files"].items():
        path = session / rel
        if not path.exists() or sha256(path) != expected:
            raise ValueError(f"sealed file {rel} is missing or altered since the run.")
    return manifest


def verify_window(window: Path) -> dict:
    manifest = json.loads((window / "window-manifest.json").read_text(encoding="utf-8"))
    for name, expected in manifest["combined_sha256"].items():
        if sha256(window / "zeek" / name) != expected:
            raise ValueError(f"{name} differs from the window manifest.")
    return manifest


def parse_journal(session: Path) -> dict:
    """Pod IPs, ordered block windows, and the desktop->node clock-offset samples."""
    blocks, ips, session_id, clocks = [], {}, None, []
    for line in (session / "journal.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        kind = event.get("event")
        if kind == "session_start":
            session_id = event["session"]
        elif kind == "pods_ready":
            ips = event["ips"]
        elif kind == "clock":
            clocks.append((float(event["desktop_mid"]), float(event["offset_s"])))
        elif kind == "block_start":
            blocks.append({"block": event["block"], "label": event["label"], "start": ts(event["utc"]), "end": None})
        elif kind == "block_end":
            for block in reversed(blocks):
                if block["block"] == event["block"] and block["end"] is None:
                    block["end"] = ts(event["utc"])
                    break
    if not ips.get("attacker") or not ips.get("victim"):
        raise ValueError("journal has no pod IPs (pods_ready).")
    if any(b["end"] is None for b in blocks):
        raise ValueError("journal has an unterminated block.")
    return {"session_id": session_id, "attacker": ips["attacker"], "victim": ips["victim"],
            "blocks": blocks, "clocks": sorted(clocks)}


def node_offset(clocks: list[tuple[float, float]], desktop_ts: float) -> float:
    """Interpolate the desktop->node clock offset (node = desktop + offset) at a desktop timestamp. Zeek conn.log
    timestamps are the node's clock; the journal's windows are the desktop's. The runner logs a `clock` sample at
    setup and at the end precisely so the two can be aligned; offsets seen so far are sub-second but drift."""
    if not clocks:
        return 0.0
    if len(clocks) == 1 or desktop_ts <= clocks[0][0]:
        return clocks[0][1]
    if desktop_ts >= clocks[-1][0]:
        return clocks[-1][1]
    for (t0, o0), (t1, o1) in zip(clocks, clocks[1:]):
        if t0 <= desktop_ts <= t1:
            return o0 + (o1 - o0) * (desktop_ts - t0) / (t1 - t0) if t1 > t0 else o0
    return clocks[-1][1]


def nmap_ports(path: Path) -> set[int]:
    """The scanned port set from this nmap XML. `-oX` lists only open ports as <port> elements and collapses
    closed ones into <extraports>, so the authoritative set is <scaninfo services="1,3-4,..."> (the ports nmap
    probed, --top-ports or -p alike); union it with any <port> portids."""
    if not path.exists():
        return set()
    try:
        root = ET.fromstring(path.read_bytes())
    except ET.ParseError:
        return set()
    ports = {int(p.get("portid")) for p in root.iter("port") if p.get("portid")}
    for info in root.iter("scaninfo"):
        for part in (info.get("services") or "").split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                ports.update(range(int(lo), int(hi) + 1))
            elif part:
                ports.add(int(part))
    return ports


SSHD_CONN = re.compile(r"Connection from \S+ port (\d+)")
SSHD_FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from \S+ port (\d+)")
SSHD_ACCEPTED = re.compile(r"Accepted password for (\S+) from \S+ port (\d+)")


def _new_sshd_session() -> dict:
    return {"failed": 0, "accepted": False, "user": None}


def parse_sshd(path: Path) -> dict[int, list[dict]]:
    """Source port -> that port's sshd sessions in log order, each {failed:int, accepted:bool, user:str}.

    The victim sshd log has no timestamps, so connections are joined by source port, and the attacker's kernel can
    reuse a port within a session (S1 attempt 5: C2-1s reused C0a's login port). So every "Connection from" line
    starts a new session record, and Failed/Accepted lines attach to the latest session on their port; join_sshd
    pairs the k-th session on a port with the k-th connection on that port."""
    by_port: dict[int, list[dict]] = defaultdict(list)
    if not path.exists():
        return by_port

    def current(port: int) -> dict:
        if not by_port[port]:  # Failed/Accepted without a Connection line (log started mid-session).
            by_port[port].append(_new_sshd_session())
        return by_port[port][-1]

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = SSHD_CONN.search(line)
        if m:
            by_port[int(m.group(1))].append(_new_sshd_session())
            continue
        m = SSHD_FAILED.search(line)
        if m:
            rec = current(int(m.group(2)))
            rec["failed"] += 1
            rec["user"] = rec["user"] or m.group(1)
            continue
        m = SSHD_ACCEPTED.search(line)
        if m:
            rec = current(int(m.group(2)))
            rec["accepted"] = True
            rec["user"] = m.group(1)
    return by_port


def reached_sshd(conn: dict) -> bool:
    """The TCP handshake completed (SYN, SYN-ACK, then the originator's ACK), so sshd accepted the connection and
    logged "Connection from". A SYN scan's S-h-R probe never reaches sshd."""
    history = str(conn.get("history") or "")
    return "S" in history and "h" in history and "A" in history


def join_sshd(connections: list[dict], sessions: dict[int, list[dict]], attacker: str, victim: str,
              ssh_port: int) -> tuple[dict[str, dict], list[int]]:
    """uid -> sshd session record, pairing each source port's connections (in conn.log time order) with that port's
    sshd sessions (in log order). A port whose connection count differs from its session count is left unjoined
    (its connections stay unlabeled) and returned, so a mismatch can never shift a session onto the wrong
    connection."""
    by_port: dict[int, list[dict]] = defaultdict(list)
    for conn in connections:
        if (conn.get("proto") == "tcp" and conn.get("id.orig_h") == attacker and conn.get("id.resp_h") == victim
                and conn.get("id.resp_p") == ssh_port and conn.get("id.orig_p") is not None and reached_sshd(conn)):
            by_port[int(conn["id.orig_p"])].append(conn)
    joined: dict[str, dict] = {}
    mismatched: list[int] = []
    for port in sorted(set(by_port) | set(sessions)):
        conns = sorted(by_port.get(port, []), key=lambda c: float(c["ts"]))
        recs = sessions.get(port, [])
        if len(conns) != len(recs):
            mismatched.append(port)
            continue
        for conn, rec in zip(conns, recs):
            joined[conn["uid"]] = rec
    return joined, mismatched


def hburst_sources(session: Path) -> dict[str, dict]:
    """Per H block: the desktop source addresses and control-plane target the burst journal recorded."""
    out: dict[str, dict] = {}
    path = session / "hbursts" / "hburst-journal.jsonl"
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("event") == "login":
            entry = out.setdefault(row["block"], {"sources": set(), "targets": set()})
            entry["sources"].add(row["source"])
            entry["targets"].add(row["target"])
    return out


def within(conn: dict, block: dict) -> bool:
    """A conn (node clock) is fully inside the block's node-aligned window (§6 'fully inside its journaled block')."""
    start = conn["ts"]
    end = conn["ts"] + float(conn.get("duration") or 0)
    return start >= block["node_start"] and end <= block["node_end"]


def http_all(http_rows: list[dict], status: int, ua_substr: str) -> bool:
    return bool(http_rows) and all(
        row.get("status_code") == status and ua_substr.lower() in str(row.get("user_agent") or "").lower()
        for row in http_rows)


def classify(conn: dict, block: dict, ctx: dict) -> tuple[str, dict] | None:
    """Return (subtype, evidence) for a connection inside `block`, or None if nothing in §6 matches it."""
    name = block["block"]
    atk, vic = ctx["attacker"], ctx["victim"]
    o, r, rp, op = conn["id.orig_h"], conn["id.resp_h"], conn.get("id.resp_p"), conn.get("id.orig_p")
    proto, state = conn.get("proto"), conn.get("conn_state")
    history = str(conn.get("history") or "")
    has_data = "D" in history or "d" in history
    http = ctx["http"].get(conn["uid"], [])
    dns = ctx["dns"].get(conn["uid"], [])

    if name == "C1":  # OTHER_ATTACK: SYN scan, service scan, ping sweep.
        if proto == "icmp" and o == atk and in_cidr(r, POD_CIDR):
            return "ping_sweep", {"icmp": True}
        if proto == "tcp" and o == atk and r == vic:
            if rp in ctx["sv_ports"] and (has_data or state in ESTABLISHED):
                return "scan_service", {"resp_p": rp, "state": state}
            if rp in ctx["scanned_ports"] and state in SCAN_PROBE_STATES and not has_data:
                return "scan_syn", {"resp_p": rp, "state": state}
        return None

    if name.startswith("C2-"):  # BRUTE_FORCE: ssh guessing; the correct-password conn is ssh_guess_success.
        if proto == "tcp" and o == atk and r == vic and rp == ctx["ssh_port"]:
            rec = ctx["sshd"].get(conn["uid"])
            if rec and rec["accepted"] and rec["user"] == DRILL_USER:
                return "ssh_guess_success", {"orig_p": op}
            if rec and rec["failed"] > 0:
                return name[3:], {"orig_p": op, "failed": rec["failed"]}
        return None

    if name == "C3":  # BRUTE_FORCE: HTTP basic-auth guessing (all 401 from hydra's UA).
        if proto == "tcp" and o == atk and r == vic and rp == ctx["http_port"] and http_all(http, 401, "hydra"):
            return "http_basic_guess", {"requests": len(http)}
        return None

    if name == "C4":  # OTHER_ATTACK: DNS tunnel between the endpoints, queries under the tunnel domain.
        if o == atk and r == vic and dns and all(str(q).lower().rstrip(".").endswith(TUNNEL_DOMAIN) for q in dns):
            return "dns_tunnel", {"queries": len(dns)}
        return None

    if name == "C5":  # DOS_DDOS: SYN burst from hping3's fixed source-port range.
        if proto == "tcp" and o == atk and r == vic and rp == ctx["http_port"] and op is not None \
                and ctx["c5_lo"] <= op <= ctx["c5_hi"]:
            return "syn_burst", {"orig_p": op}
        return None

    if name in ("H1", "H2", "H3"):  # BENIGN: desktop operator SSH bursts to the control plane.
        burst = ctx["hbursts"].get(name, {})
        if rp == 22 and o in burst.get("sources", set()) and r in burst.get("targets", set()):
            return "ssh_burst", {"source": o}
        return None

    if name in ("C0a", "C0b", "C0c"):  # BENIGN: curl to nginx, one correct login, the apt fetch (C0a).
        if proto == "tcp" and o == atk and r == vic and rp == ctx["http_port"] and http_all(http, 200, "curl"):
            return "benign_http", {"requests": len(http)}
        if proto == "tcp" and o == atk and r == vic and rp == ctx["ssh_port"]:
            rec = ctx["sshd"].get(conn["uid"])
            if rec and rec["accepted"] and not rec["failed"] and rec["user"] == DRILL_USER:
                return "benign_ssh_login", {"orig_p": op}
        if name == "C0a" and o == vic and rp in (80, 443) and not in_cidr(r, POD_CIDR):
            return "benign_apt", {"resp_h": r, "resp_p": rp}
        return None
    return None


def label(session: Path, window: Path, output: Path) -> dict:
    if output.exists():
        raise ValueError("output already exists; choose a new directory.")
    session_manifest = verify_session(session)
    window_manifest = verify_window(window)
    journal = parse_journal(session)
    cfg = session_manifest["config"]
    evidence = session / "evidence"
    # Align each block's desktop-clock window to the node clock that Zeek stamps conn.log with (§6 'fully inside').
    for b in journal["blocks"]:
        b["node_start"] = b["start"] + node_offset(journal["clocks"], b["start"])
        b["node_end"] = b["end"] + node_offset(journal["clocks"], b["end"])

    http_by_uid, dns_by_uid = defaultdict(list), defaultdict(list)
    for row in read_log(window / "zeek" / "http.log"):
        http_by_uid[row["uid"]].append(row)
    for row in read_log(window / "zeek" / "dns.log"):
        if row.get("query"):
            dns_by_uid[row["uid"]].append(row["query"])

    connections = read_log(window / "zeek" / "conn.log")
    if not connections:
        raise ValueError("window conn.log is empty.")

    c5_count = session_manifest.get("c5", {}).get("packets")  # Fall back to the pre-registered C5 shape.
    pps, seconds, base = 1000, 10, 42000
    sshd_by_uid, sshd_mismatched = join_sshd(connections, parse_sshd(evidence / "victim_var_log_drill_sshd.log"),
                                             journal["attacker"], journal["victim"], cfg["ssh_port"])
    ctx = {
        "attacker": journal["attacker"], "victim": journal["victim"],
        "ssh_port": cfg["ssh_port"], "http_port": cfg["http_port"],
        "scanned_ports": nmap_ports(evidence / "attacker_drill_c1-syn.xml"),
        "sv_ports": nmap_ports(evidence / "attacker_drill_c1-sv.xml"),
        "sshd": sshd_by_uid,
        "hbursts": hburst_sources(session),
        "http": http_by_uid, "dns": dns_by_uid,
        "c5_lo": base, "c5_hi": base + pps * seconds - 1,
    }
    labeled, provenance = [], []
    counts, by_subtype, unmatched = Counter(), Counter(), Counter()
    seen = set()
    for conn in connections:
        counts["connections"] += 1
        uid = conn["uid"]
        if uid in seen:
            raise ValueError(f"duplicate uid in conn.log: {uid}")
        seen.add(uid)
        if is_tunnel_carrier(conn):
            counts["excluded_tunnel_carrier"] += 1
            continue
        block = next((b for b in journal["blocks"] if within(conn, b)), None)
        if block is None:
            counts["outside_blocks"] += 1
            continue
        if int(conn.get("missed_bytes") or 0) != 0:
            counts["excluded_missed_bytes"] += 1
            continue
        result = classify(conn, block, ctx)
        if result is None:
            counts["unmatched_in_block"] += 1
            unmatched[(block["block"], conn.get("proto"), conn.get("id.resp_p"), conn.get("conn_state"))] += 1
            continue
        subtype, ev = result
        label_class = SUBTYPE_LABEL[subtype]
        counts["labeled"] += 1
        by_subtype[subtype] += 1
        row = {"source": f"drill-{journal['session_id']}-{subtype}", "label": label_class,
               "label_tier": LABEL_TIER, "subtype": subtype, "block": block["block"], "conn": conn}
        labeled.append(row)
        provenance.append({"uid": uid, "label": label_class, "subtype": subtype, "block": block["block"],
                           "label_tier": LABEL_TIER, "evidence": ev})

    output.mkdir(parents=True)
    (output / "reviewed.jsonl").write_text("".join(json.dumps(r) + "\n" for r in labeled), encoding="utf-8")
    (output / "reviewed-label-provenance.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in provenance), encoding="utf-8")
    report = {
        "schema_version": 1, "session_id": journal["session_id"], "label_tier": LABEL_TIER,
        "window_id": window_manifest["window_id"],
        "window": {k: window_manifest[k] for k in ("start_utc", "end_utc")},
        "pod_ips": {"attacker": journal["attacker"], "victim": journal["victim"]},
        "ports": {"ssh": cfg["ssh_port"], "http": cfg["http_port"], "scanned": len(ctx["scanned_ports"]),
                  "service": sorted(ctx["sv_ports"]), "c5_source_range": [ctx["c5_lo"], ctx["c5_hi"]]},
        "blocks": [{"block": b["block"], "label": b["label"],
                    "start_utc": datetime.fromtimestamp(b["start"], timezone.utc).isoformat(),
                    "end_utc": datetime.fromtimestamp(b["end"], timezone.utc).isoformat()} for b in journal["blocks"]],
        "sshd_join": {"joined_connections": len(sshd_by_uid), "mismatched_ports": sshd_mismatched},
        "counts": dict(counts), "labeled_by_subtype": dict(by_subtype),
        "labeled_by_class": dict(Counter(SUBTYPE_LABEL[s] for s, n in by_subtype.items() for _ in range(n))),
        "unmatched_in_block_groups": [{"count": c, "block": k[0], "proto": k[1], "resp_p": k[2], "conn_state": k[3]}
                                      for k, c in unmatched.most_common(100)],
        "inputs_sha256": {"session_manifest": sha256(session / "session-manifest.json"),
                          "window_manifest": sha256(window / "window-manifest.json")},
        "labeler_sha256": sha256(Path(__file__)),
        "outputs_sha256": {name: sha256(output / name) for name in
                           ("reviewed.jsonl", "reviewed-label-provenance.jsonl")},
        "limitations": [
            "Labels come from journal windows and protocol evidence, never from model predictions.",
            "A connection is labeled only when fully inside its block with missed_bytes == 0 and the journal's IPs.",
            "ssh connections are joined to the victim sshd log by source port and order (k-th handshake-complete "
            "connection on a port = k-th sshd session on it); a port whose counts differ stays unjoined (sshd_join).",
            "A failed or missing drill block leaves its connections unlabeled and counted, per §6.",
        ],
    }
    write_json(output / "report.json", report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--session", type=Path, required=True, help="Sealed cluster-drill run directory.")
    parser.add_argument("--window", type=Path, required=True, help="Assembled Zeek window for the drill hours.")
    parser.add_argument("--output", type=Path, required=True, help="New label version directory.")
    args = parser.parse_args()
    try:
        report = label(args.session.resolve(), args.window.resolve(), args.output.resolve())
    except (ValueError, KeyError, OSError) as exc:
        parser.exit(2, f"Refused: {exc}\n")
    print(json.dumps({k: report[k] for k in ("counts", "labeled_by_subtype", "labeled_by_class")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
