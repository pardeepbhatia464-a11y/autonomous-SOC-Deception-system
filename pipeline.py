import uuid
from datetime import datetime, timezone
from typing import Dict, Any

from modules.deception_engine import process_deception_event
from modules.behavioral_engine import analyze_behavior
from modules.decision_layer import generate_soc_decision
from modules.policy_orchestrator import validate_policy, execute_response
from storage.event_store import EventStore


async def run_soc_pipeline(
    raw_event: Dict[str, Any],
    event_store: EventStore,
    policy_config: Dict[str, Any],
    operator_approved: bool = False
) -> Dict[str, Any]:
    """
    End-to-end Autonomous SOC Deception Pipeline:
    Module 1 (Deception) -> Event Store -> Module 2 (Behavioral) ->
    AI Decision Layer -> Policy Guard -> Response Orchestrator.
    Wrapped in modular try/except blocks for graceful degradation.
    """
    case_id = f"case-{uuid.uuid4().hex[:10]}"
    created_at = datetime.now(timezone.utc).isoformat()

    # 1. Module 1: Deception Infrastructure & Telemetry Normalization
    try:
        deception_result = process_deception_event(raw_event)
    except Exception as e:
        deception_result = {
            "module": "deception",
            "status": "error",
            "error": str(e)
        }

    event_store.store_event(deception_result)

    # Determine source IP for correlation
    source_ip = (
        deception_result.get("event", {}).get("source_ip")
        if deception_result.get("status") == "complete"
        else raw_event.get("source_ip") if isinstance(raw_event, dict) else None
    )

    # 2. Module 2: Behavioral Threat Detection & Attacker Fingerprinting
    try:
        related_events = event_store.load_related_events(source_ip) if source_ip else []
        behavioral_result = analyze_behavior(related_events, source_ip)
    except Exception as e:
        behavioral_result = {
            "module": "behavioral_detection",
            "status": "error",
            "error": str(e),
            "behavioral_score": 0
        }

    # 3. AI/SOC Decision Layer
    try:
        ai_decision = generate_soc_decision(deception_result, behavioral_result)
    except Exception as e:
        ai_decision = {
            "priority": "LOW",
            "behavior": "UNKNOWN",
            "confidence": 0.0,
            "summary": f"Decision layer degraded: {e}",
            "evidence": [],
            "recommended_action": "ALERT_SOC_ANALYST",
            "requires_policy_approval": True
        }

    # 4. Policy Guard & Response Orchestrator
    try:
        b_score = behavioral_result.get("behavioral_score", 0)
        policy_validation = validate_policy(
            decision=ai_decision,
            source_ip=source_ip or "0.0.0.0",
            behavioral_score=b_score,
            policy_config=policy_config,
            operator_approved=operator_approved
        )
        response_execution = execute_response(
            policy_result=policy_validation,
            source_ip=source_ip or "0.0.0.0",
            event_store=event_store,
            simulation_mode=policy_config.get("simulation_mode", True)
        )
    except Exception as e:
        policy_validation = {"allowed": False, "approved_action": "ERROR", "reason": str(e)}
        response_execution = {"status": "error", "error": str(e)}

    pipeline_output = {
        "case_id": case_id,
        "created_at": created_at,
        "source_ip": source_ip or "unknown",
        "event_id": deception_result.get("event", {}).get("event_id", "none"),
        "behavior": behavioral_result.get("behavior", "UNKNOWN"),
        "behavioral_score": behavioral_result.get("behavioral_score", 0),
        "deception": deception_result,
        "behavioral_detection": behavioral_result,
        "ai_decision": ai_decision,
        "policy_validation": policy_validation,
        "response_execution": response_execution
    }

    if deception_result.get("status") == "complete":
        event_store.store_case(pipeline_output)

    return pipeline_output
