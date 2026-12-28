from datetime import datetime
from typing import List, Dict, Any, Tuple


def _parse_iso_ts(ts_str: str) -> float:
    try:
        cleaned = ts_str.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned).timestamp()
    except Exception:
        return 0.0


def build_event_sequence(events: List[Dict[str, Any]], source_ip: str) -> List[Dict[str, Any]]:
    """
    Step 1: Filters events belonging to the target source_ip and orders them chronologically.
    """
    if not source_ip:
        return []
    related = [e for e in events if e.get("source_ip") == source_ip]
    return sorted(related, key=lambda e: (_parse_iso_ts(e.get("timestamp", "")), e.get("timestamp", "")))


def extract_behavior_features(sequence: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Step 2: Converts chronological event sequence into interpretable behavioral features.
    """
    if not sequence:
        return {}

    unique_assets = set()
    unique_protocols = set()
    event_types = []
    failed_auth_count = 0
    successful_login_count = 0
    command_exec_count = 0
    canary_trigger_count = 0
    file_access_count = 0
    probe_count = 0
    commands_observed = []

    for ev in sequence:
        etype = ev.get("event_type", "")
        event_types.append(etype)
        if ev.get("asset_id"):
            unique_assets.add(ev["asset_id"])
        if ev.get("protocol"):
            unique_protocols.add(ev["protocol"])

        if etype == "INVALID_CREDENTIAL_USE":
            failed_auth_count += 1
        elif etype == "DECOY_LOGIN":
            successful_login_count += 1
        elif etype == "DECOY_COMMAND":
            command_exec_count += 1
            cmd = ev.get("metadata", {}).get("command")
            if cmd:
                commands_observed.append(cmd)
        elif etype == "CANARY_TRIGGER":
            canary_trigger_count += 1
        elif etype == "SUSPICIOUS_FILE_ACCESS":
            file_access_count += 1
        elif etype in {"PORT_PROBE", "DECOY_HTTP_ACCESS"}:
            probe_count += 1

    timestamps = [_parse_iso_ts(e.get("timestamp", "")) for e in sequence]
    valid_ts = [t for t in timestamps if t > 0]
    if len(valid_ts) >= 2:
        intervals = [max(0.0, valid_ts[i + 1] - valid_ts[i]) for i in range(len(valid_ts) - 1)]
        avg_interval_sec = round(sum(intervals) / len(intervals), 2)
        total_duration_sec = round(valid_ts[-1] - valid_ts[0], 2)
    else:
        avg_interval_sec = 0.0
        total_duration_sec = 0.0

    return {
        "total_events": len(sequence),
        "unique_decoys_touched": len(unique_assets),
        "decoys_list": sorted(list(unique_assets)),
        "distinct_protocols": len(unique_protocols),
        "protocols_list": sorted(list(unique_protocols)),
        "failed_auth_attempts": failed_auth_count,
        "successful_decoy_logins": successful_login_count,
        "command_executions": command_exec_count,
        "canary_triggers": canary_trigger_count,
        "suspicious_file_accesses": file_access_count,
        "recon_probes": probe_count,
        "avg_inter_event_seconds": avg_interval_sec,
        "session_duration_seconds": total_duration_sec,
        "commands_observed": commands_observed[-5:]
    }


def build_behavior_graph(sequence: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Step 3: Builds a directed transition graph and Markov transition probability matrix
    across consecutive event types.
    """
    counts: Dict[str, Dict[str, int]] = {}
    for i in range(len(sequence) - 1):
        src = sequence[i].get("event_type", "UNKNOWN")
        dst = sequence[i + 1].get("event_type", "UNKNOWN")
        counts.setdefault(src, {})
        counts[src][dst] = counts[src].get(dst, 0) + 1

    probabilities: Dict[str, Dict[str, float]] = {}
    for src, targets in counts.items():
        total = sum(targets.values())
        probabilities[src] = {
            dst: round(cnt / total, 3) for dst, cnt in targets.items()
        }

    return {
        "transition_counts": counts,
        "markov_probabilities": probabilities,
        "unique_states": sorted(list({e.get("event_type", "UNKNOWN") for e in sequence}))
    }


def classify_behavior(features: Dict[str, Any], graph: Dict[str, Any]) -> Tuple[str, int, List[str]]:
    """
    Step 4: Maps extracted features and transition graph to an explainable behavior category,
    computes behavioral risk score (0-100), and generates human-readable evidence bullets.
    """
    evidence: List[str] = []
    score = 0

    # Active indicators
    active_categories = set()

    if features.get("recon_probes", 0) > 0:
        active_categories.add("RECONNAISSANCE")
        probe_pts = min(20, features["recon_probes"] * 7)
        score += probe_pts
        evidence.append(f"Observed {features['recon_probes']} reconnaissance/web probe(s)")

    if features.get("failed_auth_attempts", 0) >= 2 or features.get("successful_decoy_logins", 0) >= 1:
        active_categories.add("CREDENTIAL_ATTACK")
        cred_pts = min(25, features["failed_auth_attempts"] * 6 + features["successful_decoy_logins"] * 15)
        score += cred_pts
        evidence.append(
            f"Credential activity: {features['failed_auth_attempts']} failed attempt(s), "
            f"{features['successful_decoy_logins']} decoy login(s)"
        )

    if features.get("unique_decoys_touched", 0) >= 2:
        active_categories.add("LATERAL_MOVEMENT_INDICATOR")
        lat_pts = min(25, (features["unique_decoys_touched"] - 1) * 12)
        score += lat_pts
        evidence.append(
            f"Touched {features['unique_decoys_touched']} distinct decoy assets ({', '.join(features['decoys_list'])})"
        )

    if features.get("canary_triggers", 0) > 0 or features.get("suspicious_file_accesses", 0) > 0:
        active_categories.add("DATA_ACCESS_INDICATOR")
        data_pts = min(40, features["canary_triggers"] * 35 + features["suspicious_file_accesses"] * 20)
        score += data_pts
        if features["canary_triggers"] > 0:
            evidence.append(f"High-confidence canary token/file triggered ({features['canary_triggers']}x)")
        if features["suspicious_file_accesses"] > 0:
            evidence.append(f"Suspicious honey-file access detected ({features['suspicious_file_accesses']}x)")

    if features.get("command_executions", 0) > 0:
        active_categories.add("COMMAND_EXECUTION")
        cmd_pts = min(30, features["command_executions"] * 15)
        score += cmd_pts
        evidence.append(f"Executed {features['command_executions']} command(s) inside decoy shell")

    if features.get("distinct_protocols", 0) >= 2:
        score += 10
        evidence.append(f"Multi-protocol activity across {', '.join(features['protocols_list'])}")

    # Category resolution
    if len(active_categories) >= 2:
        behavior = "MULTI_STAGE_ACTIVITY"
        score += 10  # Progression bonus
    elif len(active_categories) == 1:
        behavior = next(iter(active_categories))
    else:
        behavior = "RECONNAISSANCE"
        score = max(score, 10)
        if not evidence:
            evidence.append("Initial low-volume interaction with deception asset")

    return behavior, min(100, score), evidence


def analyze_behavior(events: List[Dict[str, Any]], source_ip: str) -> Dict[str, Any]:
    """
    Step 5 / Module 2 Public Integration Contract:
    Builds sequence, extracts features, constructs Markov transition graph,
    and classifies attacker behavior with transparent evidence.
    """
    sequence = build_event_sequence(events, source_ip)
    if not sequence:
        return {
            "module": "behavioral_detection",
            "status": "no_events",
            "source_ip": source_ip,
            "behavior": "NONE",
            "behavioral_score": 0,
            "event_count": 0,
            "evidence": [],
            "features": {},
            "behavior_graph": {"transition_counts": {}, "markov_probabilities": {}, "unique_states": []}
        }

    features = extract_behavior_features(sequence)
    graph = build_behavior_graph(sequence)
    behavior, score, evidence = classify_behavior(features, graph)

    return {
        "module": "behavioral_detection",
        "status": "complete",
        "source_ip": source_ip,
        "behavior": behavior,
        "behavioral_score": score,
        "event_count": len(sequence),
        "evidence": evidence,
        "features": features,
        "behavior_graph": graph,
        "timeline": [
            {
                "event_id": e.get("event_id"),
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "asset_id": e.get("asset_id"),
                "protocol": e.get("protocol")
            }
            for e in sequence
        ]
    }
