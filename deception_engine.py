import os
import json
import uuid
import socket
from datetime import datetime, timezone
from typing import Dict, Any, Optional

VALID_EVENT_TYPES = {
    "DECOY_LOGIN",
    "DECOY_COMMAND",
    "CANARY_TRIGGER",
    "DECOY_HTTP_ACCESS",
    "PORT_PROBE",
    "INVALID_CREDENTIAL_USE",
    "SUSPICIOUS_FILE_ACCESS"
}

EVENT_TYPE_ALIASES = {
    "SSH_LOGIN": "DECOY_LOGIN",
    "LOGIN_ATTEMPT": "DECOY_LOGIN",
    "FAILED_LOGIN": "INVALID_CREDENTIAL_USE",
    "INVALID_PASSWORD": "INVALID_CREDENTIAL_USE",
    "CMD_EXEC": "DECOY_COMMAND",
    "SHELL_COMMAND": "DECOY_COMMAND",
    "HTTP_GET": "DECOY_HTTP_ACCESS",
    "HTTP_POST": "DECOY_HTTP_ACCESS",
    "WEB_PROBE": "DECOY_HTTP_ACCESS",
    "SCAN": "PORT_PROBE",
    "FILE_READ": "SUSPICIOUS_FILE_ACCESS",
    "CANARY_ACCESS": "CANARY_TRIGGER"
}


def _check_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def deploy_decoys(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 1: Verifies that configured decoy assets/services are available,
    isolated, and observable.
    """
    if not isinstance(config, dict) or "decoys" not in config:
        raise ValueError("Invalid decoy configuration: missing 'decoys' list.")

    decoys_status = []
    for item in config["decoys"]:
        asset_id = item.get("id", "unknown-asset")
        service = item.get("service", "UNKNOWN")
        enabled = item.get("enabled", True)

        if not enabled:
            status = "disabled"
        elif "path" in item:
            # Verify canary file exists and is readable
            path = item["path"]
            status = "healthy" if os.path.exists(path) else "missing_canary_file"
        elif "port" in item:
            host = item.get("host", "127.0.0.1")
            port = int(item["port"])
            is_listening = _check_port_open(host, port)
            status = "healthy" if is_listening else "configured_standby"
        else:
            status = "healthy"

        decoys_status.append({
            "asset_id": asset_id,
            "name": item.get("name", asset_id),
            "service": service,
            "protocol": item.get("protocol", "UNKNOWN"),
            "status": status
        })

    return {
        "status": "ready",
        "environment": config.get("environment", "isolated_lab"),
        "decoys": decoys_status
    }


def capture_interaction(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 2: Captures and validates security-relevant interaction fields
    without leaking sensitive production internals.
    """
    if not isinstance(raw_event, dict):
        raise ValueError("Malformed telemetry: raw_event must be a JSON object/dict.")

    source_ip = raw_event.get("source_ip") or raw_event.get("src_ip")
    if not source_ip or not isinstance(source_ip, str):
        raise ValueError("Malformed telemetry: missing or invalid 'source_ip'.")

    raw_type = str(raw_event.get("event_type", "")).strip().upper()
    if not raw_type:
        raise ValueError("Malformed telemetry: missing 'event_type'.")

    ts = raw_event.get("timestamp")
    if not ts:
        ts = datetime.now(timezone.utc).isoformat()

    return {
        "timestamp": str(ts),
        "source_ip": source_ip.strip(),
        "destination": raw_event.get("destination") or raw_event.get("dst_ip") or "127.0.0.1",
        "protocol": str(raw_event.get("protocol", "UNKNOWN")).upper(),
        "event_type": raw_type,
        "username": raw_event.get("username"),
        "command": raw_event.get("command") or raw_event.get("payload"),
        "asset_id": raw_event.get("asset_id") or "decoy-unassigned",
        "extra_metadata": raw_event.get("metadata") if isinstance(raw_event.get("metadata"), dict) else {}
    }


def normalize_event(captured_event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 3: Converts heterogeneous events from SSH, HTTP, canary files, and
    network sensors into the standard SOC event schema.
    """
    raw_type = captured_event.get("event_type", "PORT_PROBE")
    canonical_type = EVENT_TYPE_ALIASES.get(raw_type, raw_type)
    if canonical_type not in VALID_EVENT_TYPES:
        canonical_type = "PORT_PROBE"

    severity_map = {
        "CANARY_TRIGGER": "CRITICAL",
        "DECOY_COMMAND": "HIGH",
        "DECOY_LOGIN": "HIGH",
        "SUSPICIOUS_FILE_ACCESS": "HIGH",
        "INVALID_CREDENTIAL_USE": "MEDIUM",
        "DECOY_HTTP_ACCESS": "MEDIUM",
        "PORT_PROBE": "LOW"
    }

    metadata = dict(captured_event.get("extra_metadata", {}))
    if captured_event.get("destination"):
        metadata["destination"] = captured_event["destination"]
    if captured_event.get("username"):
        metadata["username"] = captured_event["username"]
    if captured_event.get("command"):
        metadata["command"] = captured_event["command"]

    return {
        "event_id": f"evt-{uuid.uuid4().hex[:12]}",
        "timestamp": captured_event["timestamp"],
        "source_ip": captured_event["source_ip"],
        "asset_id": captured_event["asset_id"],
        "event_type": canonical_type,
        "protocol": captured_event["protocol"],
        "severity": severity_map.get(canonical_type, "LOW"),
        "metadata": metadata
    }


def score_deception_event(event: Dict[str, Any]) -> int:
    """
    Step 4: Assigns an initial transparent rule-based risk score (0-100)
    before behavioral sequence correlation.
    """
    etype = event.get("event_type", "")
    metadata = event.get("metadata", {})
    score = 0

    base_weights = {
        "CANARY_TRIGGER": 65,
        "DECOY_COMMAND": 35,
        "SUSPICIOUS_FILE_ACCESS": 30,
        "DECOY_LOGIN": 25,
        "INVALID_CREDENTIAL_USE": 15,
        "DECOY_HTTP_ACCESS": 15,
        "PORT_PROBE": 10
    }
    score += base_weights.get(etype, 10)

    # Context modifiers
    cmd = str(metadata.get("command", "")).lower()
    high_risk_keywords = ["wget", "curl", "chmod", "nc ", "bash", "python", "/etc/shadow", "cat ", "aws", "env"]
    if any(kw in cmd for kw in high_risk_keywords):
        score += 20

    username = str(metadata.get("username", "")).lower()
    if username in {"root", "admin", "administrator", "svc-backup-prod", "fin_admin"}:
        score += 10

    return min(100, max(0, score))


def process_deception_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Module 1 Public Integration Contract:
    Captures, normalizes, and scores a raw deception event.
    """
    event = capture_interaction(raw_event)
    normalized = normalize_event(event)
    risk = score_deception_event(normalized)
    return {
        "module": "deception",
        "status": "complete",
        "event": normalized,
        "initial_risk_score": risk
    }


# Alias matching playbook mention
collect_deception_event = process_deception_event
