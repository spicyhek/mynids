"""Label live homelab traffic BENIGN by operator allowlist rules, for training and validation pools.

The homelab sessions behind baseline-v2 are a few hours of deliberate captures. The live sensor's hourly Zeek logs
are weeks of the real network, including the traffic the model still gets wrong (refused DNS over TCP, aborted
probes, the operator's SSH), which alert rules clear today. This tool turns a window of those logs into the same
allowlist-benign tier as tools/label_homelab_benign.py, with the same rule engine and scan guard, and two changes:

- No capture session exists, so `assemble` copies the window's hourly logs into one bundle and seals it with a
  manifest of every input's hash. A policy pins that manifest instead of a session manifest.
- Live traffic includes real attacks. Connections that carried a web probe (sensor/web_probes.py probe-path rule)
  or several 4xx answers are never labeled, and nor is anything in a policy exclusion window.

`label` also tags each labeled connection with a traffic family chosen from connection attributes only (never
model output) and writes per-(split, family bucket) files, so a recipe can keep the rare hard families whole and
cap the abundant background. One assembled conn.log serves every partition as window context.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import re

from sensor.web_probes import PROBE
from sensor.zeek_features_v2 import is_tunnel_carrier
from tools.label_homelab_benign import match_rule, network_name, read_log, scan_guard, timestamp
from tools.label_homelab_benign import load_policy as load_allowlist_policy
from tools.training_data import sha256, write_json

LOG_TYPES = ("conn", "ssl", "http", "dns", "ssh")
HOURLY = re.compile(r"^(conn|ssl|http|dns|ssh)\.(\d{4}-\d{2}-\d{2}-\d{2})-(\d{2})-(\d{2})\.log$")
MANIFEST = "window-manifest.json"
ESTABLISHED = frozenset({"SF", "S1", "S2", "S3"})
HARD_FAMILIES = ("ssh", "tcp_failed_or_reset", "tcp_no_payload", "connectivity_probe")


def hour(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.minute or parsed.second or parsed.microsecond:
        raise ValueError(f"{value!r} must be a whole UTC hour with a timezone, e.g. 2026-11-20T00:00:00Z.")
    return parsed.astimezone(UTC)


def rotation_time(name: str) -> datetime | None:
    match = HOURLY.match(name)
    if not match:
        return None
    return datetime.strptime(f"{match[2]}-{match[3]}-{match[4]}", "%Y-%m-%d-%H-%M-%S").replace(tzinfo=UTC)


def assemble(logs: Path, start: str, end: str, warmup_hours: int, output: Path) -> dict:
    """Concatenate the window's rotated hourly logs, in rotation order, into one sealed bundle."""
    begin, finish = hour(start), hour(end)
    if finish <= begin or not 0 <= warmup_hours <= 24:
        raise ValueError("The window must end after it starts, with 0-24 warm-up hours.")
    if output.exists():
        raise ValueError("Window output already exists; choose a new window directory.")
    first = begin - timedelta(hours=warmup_hours)
    chosen = defaultdict(list)
    for path in sorted(logs.iterdir()):
        rotated = rotation_time(path.name)
        if rotated is not None and first <= rotated < finish:
            chosen[path.name.split(".", 1)[0]].append((rotated, path))
    if not chosen["conn"]:
        raise ValueError("No rotated conn logs fall inside the window.")
    (output / "zeek").mkdir(parents=True)
    sources, combined = [], {}
    for kind in LOG_TYPES:
        files = sorted(chosen[kind])
        if not files:
            continue
        target = output / "zeek" / f"{kind}.log"
        with target.open("wb") as sink:
            for _, path in files:
                data = path.read_bytes()
                if data and not data.endswith(b"\n"):
                    raise ValueError(f"{path.name} ends mid-record; copy it again after rotation.")
                sink.write(data)
                sources.append({"name": path.name, "bytes": len(data), "sha256": sha256(path)})
        combined[f"{kind}.log"] = sha256(target)
    manifest = {"schema_version": 1, "window_id": output.name, "start_utc": begin.isoformat(),
                "end_utc": finish.isoformat(), "warmup_start_utc": first.isoformat(), "sources": sources,
                "combined_sha256": combined,
                "note": "Warm-up rows only give window context; label never labels connections before start_utc."}
    write_json(output / MANIFEST, manifest)
    return manifest


def load_policy(path: Path) -> dict:
    policy = load_allowlist_policy(path)
    exclusions = policy["exclusions"]
    if exclusions.get("activities"):
        raise ValueError("Live windows have no activity journal; use exclusions.windows instead.")
    limit = exclusions.get("max_client_errors_per_connection")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("exclusions.max_client_errors_per_connection must be a positive integer.")
    return policy


def verify_window(window: Path, policy: dict) -> dict:
    manifest = json.loads((window / MANIFEST).read_text(encoding="utf-8"))
    if (sha256(window / MANIFEST) != policy["session"]["manifest_sha256"]
            or manifest["window_id"] != policy["session"]["session_id"]):
        raise ValueError("Policy is pinned to a different window or manifest.")
    for name, expected in manifest["combined_sha256"].items():
        if sha256(window / "zeek" / name) != expected:
            raise ValueError(f"{name} no longer matches the window manifest.")
    return manifest


def web_attack_uids(http_rows: list[dict], max_client_errors: int) -> dict[str, str]:
    """Connections that carried a probe-path request or too many 4xx answers: never labeled benign."""
    errors, flagged = Counter(), {}
    for row in http_rows:
        if PROBE.search(str(row.get("uri") or "")):
            flagged.setdefault(row["uid"], "web_probe")
        status = row.get("status_code")
        if isinstance(status, int) and 400 <= status < 500:
            errors[row["uid"]] += 1
            if errors[row["uid"]] >= max_client_errors:
                flagged.setdefault(row["uid"], "client_errors")
    return flagged


def family(conn: dict, http_rows: list[dict]) -> str:
    """Traffic family from connection attributes only; the hard families are where baseline-v2 is weak."""
    if conn["proto"] == "tcp":
        if conn["id.resp_p"] == 22 or "ssh" in str(conn.get("service") or "").split(","):
            return "ssh"
        if conn.get("conn_state") not in ESTABLISHED:
            return "tcp_failed_or_reset"
        history = str(conn.get("history") or "")
        if "D" not in history and "d" not in history:
            return "tcp_no_payload"
    if any(str(row.get("uri") or "").startswith("/generate_204") for row in http_rows):
        return "connectivity_probe"
    return "background"


def label_window(window: Path, policy_path: Path, output: Path, source_prefix: str, split_at: str) -> dict:
    if output.exists():
        raise ValueError("Label output already exists; choose a new version directory.")
    if not source_prefix.strip() or len(source_prefix) > 100:
        raise ValueError("Source prefix must be 1-100 characters.")
    policy = load_policy(policy_path)
    manifest = verify_window(window, policy)
    start, end, split = (timestamp(manifest["start_utc"]), timestamp(manifest["end_utc"]),
                         hour(split_at).timestamp())
    if not start < split <= end:
        raise ValueError("split_at must fall inside the window (validation may be empty only at end_utc).")
    zeek = window / "zeek"
    connections = read_log(zeek / "conn.log")
    evidence = {"ssl": defaultdict(list), "http": defaultdict(list), "dns": defaultdict(list)}
    for row in read_log(zeek / "ssl.log"):
        evidence["ssl"][row["uid"]].append(row.get("server_name"))
    http_rows = read_log(zeek / "http.log")
    for row in http_rows:
        evidence["http"][row["uid"]].append(row)
    for row in read_log(zeek / "dns.log"):
        if row.get("query"):
            evidence["dns"][row["uid"]].append(row["query"])
    attacks = web_attack_uids(http_rows, policy["exclusions"]["max_client_errors_per_connection"])
    pad = float(policy["exclusions"].get("pad_seconds", 5))
    windows = [(timestamp(w["start_utc"]) - pad, timestamp(w["end_utc"]) + pad, w["reason"])
               for w in policy["exclusions"].get("windows", [])]
    flagged = scan_guard([c for c in connections if not is_tunnel_carrier(c)], policy["exclusions"])
    networks = policy["_networks"]

    partitions = defaultdict(list)
    provenance, counts, by_rule, families, unmatched = [], Counter(), Counter(), Counter(), Counter()
    seen = set()
    for conn in connections:
        counts["connections"] += 1
        if conn["uid"] in seen:
            raise ValueError(f"Duplicate uid in conn.log: {conn['uid']}")
        seen.add(conn["uid"])
        if is_tunnel_carrier(conn):
            counts["excluded_tunnel_carrier"] += 1
            continue
        begin, finish = conn["ts"], conn["ts"] + float(conn.get("duration") or 0)
        if begin < start or begin >= end:
            counts["outside_window"] += 1
            continue
        if any(begin <= high and finish >= low for low, high, _ in windows):
            counts["excluded_window"] += 1
            continue
        if conn["uid"] in attacks:
            counts[f"excluded_{attacks[conn['uid']]}"] += 1
            continue
        if conn["id.orig_h"] in flagged:
            counts["excluded_scan_guard"] += 1
            continue
        matches = {}
        for rule in policy["rules"]:
            found = match_rule(conn, rule, evidence)
            if found is not None:
                matches[rule["name"]] = found
        if not matches:
            counts["unmatched"] += 1
            tls, http = evidence["ssl"].get(conn["uid"]), evidence["http"].get(conn["uid"])
            unmatched[(conn["proto"], network_name(conn["id.orig_h"], networks),
                       network_name(conn["id.resp_h"], networks), conn["id.resp_p"], conn.get("service"),
                       conn.get("conn_state"), (tls or [None])[0] or ((http or [{}])[0].get("host")))] += 1
            continue
        kind = family(conn, evidence["http"].get(conn["uid"], []))
        split_name = "train" if begin < split else "validation"
        bucket = "background" if kind == "background" else "hard"
        counts["labeled"] += 1
        by_rule.update(matches.keys())
        families[(split_name, kind)] += 1
        partitions[f"{split_name}-{bucket}"].append(
            {"source": f"{source_prefix}-{split_name}-{bucket}", "label": "BENIGN",
             "label_tier": policy["label_tier"], "conn": conn})
        provenance.append({"uid": conn["uid"], "label": "BENIGN", "label_tier": policy["label_tier"],
                           "split": split_name, "family": kind, "rules": sorted(matches),
                           "evidence": {name: value for name, value in matches.items() if value}})

    output.mkdir(parents=True)
    names = {}
    for name, rows in sorted(partitions.items()):
        names[name] = f"{name}.jsonl"
        (output / names[name]).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    (output / "reviewed-label-provenance.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in provenance), encoding="utf-8")
    report = {
        "schema_version": 1, "source_prefix": source_prefix, "label_tier": policy["label_tier"],
        "window_id": manifest["window_id"], "window": {key: manifest[key] for key in ("start_utc", "end_utc")},
        "split_at_utc": hour(split_at).isoformat(), "attestation": policy["session"]["attestation"],
        "counts": dict(counts), "labeled_by_rule": dict(by_rule),
        "labeled_by_split_and_family": {f"{s}/{f}": n for (s, f), n in sorted(families.items())},
        "partitions": {name: len(rows) for name, rows in sorted(partitions.items())},
        "web_attack_connections": len(attacks), "scan_guard_originators": flagged,
        "exclusion_windows": [{"start": low, "end": high, "reason": reason} for low, high, reason in windows],
        "unmatched_groups": [{"count": count, "proto": key[0], "orig_network": key[1], "resp_network": key[2],
                              "resp_port": key[3], "service": key[4], "conn_state": key[5], "name": key[6]}
                             for key, count in unmatched.most_common(100)],
        "inputs_sha256": {"policy": sha256(policy_path), "window_manifest": policy["session"]["manifest_sha256"]},
        "labeler_sha256": sha256(Path(__file__)),
        "outputs_sha256": {name: sha256(output / name) for name in
                           (*names.values(), "reviewed-label-provenance.jsonl")},
        "limitations": [
            "Allowlist labels assert the traffic type is expected on this network, not that each flow was inspected.",
            "Live traffic is not attested free of attacks the way a passive capture session is: probes and scans "
            "are excluded by rule, and anything they miss could be mislabeled BENIGN.",
            "Families come from connection attributes, never from model output.",
            "Keep this tier distinguishable from strictly reviewed labels in recipes and reports.",
        ],
    }
    write_json(output / "report.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble", help="Seal a window of rotated hourly Zeek logs into one bundle.")
    build.add_argument("--logs", type=Path, required=True, help="Directory of rotated hourly Zeek logs.")
    build.add_argument("--start", required=True, help="First labeled hour, e.g. 2026-11-20T00:00:00Z.")
    build.add_argument("--end", required=True, help="End hour (exclusive).")
    build.add_argument("--warmup-hours", type=int, default=1, help="Context-only hours before start.")
    build.add_argument("--output", type=Path, required=True, help="New window directory; its name is the window ID.")
    label = commands.add_parser("label", help="Label a sealed window with a pinned allowlist policy.")
    label.add_argument("--window", type=Path, required=True)
    label.add_argument("--policy", type=Path, required=True)
    label.add_argument("--output", type=Path, required=True, help="New label version directory.")
    label.add_argument("--source-prefix", required=True)
    label.add_argument("--split-at", required=True, help="Connections from this hour on go to validation.")
    args = parser.parse_args()
    try:
        if args.command == "assemble":
            result = assemble(args.logs, args.start, args.end, args.warmup_hours, args.output)
            summary = {"window_id": result["window_id"], "sources": len(result["sources"]),
                       "combined_sha256": result["combined_sha256"],
                       "manifest_sha256": sha256(args.output / MANIFEST)}
        else:
            result = label_window(args.window, args.policy, args.output, args.source_prefix, args.split_at)
            summary = {key: result[key] for key in ("counts", "partitions", "labeled_by_split_and_family")}
    except (ValueError, KeyError, OSError) as exc:
        parser.exit(2, f"Refused: {exc}\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
