import os
import json
from typing import Dict, Any, Optional

def generate_soc_decision(
    deception_result: Dict[str, Any],
    behavioral_result: Dict[str, Any],
    llm_api_key: Optional[str] = None
) -> Dict[str, Any]:
    """
    AI/SOC Decision Layer:
    Synthesizes Module 1 and Module 2 evidence into a structured triage recommendation.
    Operates deterministically offline by default, with optional LLM synthesis if configured.
    Strictly separated from enforcement (Policy Guard validates every output).
    """
    if behavioral_result.get("status") != "complete":
        return {
            "priority": "LOW",
            "behavior": "UNKNOWN",
            "confidence": 0.25,
            "summary": "Insufficient behavioral sequence data to escalate; continuing passive observation.",
            "evidence": ["Single or incomplete telemetry record"],
            "recommended_action": "MONITOR_ONLY",
            "requires_policy_approval": False,
            "model_version": "soc-triage-deterministic-v1.0"
        }

    score = behavioral_result.get("behavioral_score", 0)
    init_score = deception_result.get("initial_risk_score", 0)
    combined_risk = max(score, init_score)
    behavior = behavioral_result.get("behavior", "RECONNAISSANCE")
    source_ip = behavioral_result.get("source_ip", "unknown")
    evidence = list(behavioral_result.get("evidence", []))
    features = behavioral_result.get("features", {})

    # Determine Priority, Confidence, and Recommended Action from structured evidence
    if combined_risk >= 80 or features.get("canary_triggers", 0) > 0:
        priority = "CRITICAL"
        confidence = round(min(0.98, 0.78 + (combined_risk / 500.0)), 2)
        recommended_action = "ISOLATE_SOURCE"
        requires_approval = True
    elif combined_risk >= 60 or behavior in {"MULTI_STAGE_ACTIVITY", "COMMAND_EXECUTION", "DATA_ACCESS_INDICATOR"}:
        priority = "HIGH"
        confidence = round(min(0.92, 0.70 + (combined_risk / 450.0)), 2)
        recommended_action = "BLOCK_SOURCE_IP"
        requires_approval = True
    elif combined_risk >= 35 or behavior in {"CREDENTIAL_ATTACK", "LATERAL_MOVEMENT_INDICATOR"}:
        priority = "MEDIUM"
        confidence = round(min(0.82, 0.55 + (combined_risk / 400.0)), 2)
        recommended_action = "RATE_LIMIT_SOURCE"
        requires_approval = False
    else:
        priority = "LOW"
        confidence = 0.50
        recommended_action = "ALERT_SOC_ANALYST"
        requires_approval = False

    if features.get("canary_triggers", 0) > 0 and recommended_action != "ISOLATE_SOURCE":
        recommended_action = "ROTATE_CANARY_CREDENTIALS"

    summary = (
        f"Source {source_ip} exhibited {behavior} across {features.get('unique_decoys_touched', 1)} decoy asset(s) "
        f"({features.get('total_events', 1)} correlated event(s), risk score {combined_risk}/100). "
        f"Recommended action: {recommended_action}."
    )

    return {
        "priority": priority,
        "behavior": behavior,
        "confidence": confidence,
        "summary": summary,
        "evidence": evidence if evidence else ["Deception asset interaction recorded"],
        "recommended_action": recommended_action,
        "requires_policy_approval": requires_approval,
        "model_version": "soc-triage-deterministic-v1.0"
    }
