import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Dict, Any
from storage.event_store import EventStore


def _is_protected_ip(ip_str: str, protected_subnets: list) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        for cidr in protected_subnets:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
    except ValueError:
        return True  # Fail-safe: treat unparseable IP as protected
    return False


def validate_policy(
    decision: Dict[str, Any],
    source_ip: str,
    behavioral_score: int,
    policy_config: Dict[str, Any],
    operator_approved: bool = False
) -> Dict[str, Any]:
    """
    Policy Guard:
    Enforces allowlisted action vocabulary, confidence/risk thresholds,
    protected subnet safeguards, and human-in-the-loop approval rules.
    """
    action = decision.get("recommended_action", "MONITOR_ONLY")
    confidence = float(decision.get("confidence", 0.0))
    allowlist = set(policy_config.get("allowlisted_actions", []))
    min_conf = float(policy_config.get("auto_enforce_min_confidence", 0.85))
    min_risk = int(policy_config.get("auto_enforce_min_risk_score", 75))
    human_required = set(policy_config.get("require_human_approval_for", []))
    protected_subnets = policy_config.get("protected_subnets", [])

    # 1. Allowlist check
    if action not in allowlist:
        return {
            "allowed": False,
            "approved_action": "ALERT_SOC_ANALYST",
            "reason": f"Action '{action}' rejected: not in allowlisted response vocabulary."
        }

    # 2. Protected infrastructure check
    if action in {"BLOCK_SOURCE_IP", "ISOLATE_SOURCE", "RATE_LIMIT_SOURCE"}:
        if _is_protected_ip(source_ip, protected_subnets):
            return {
                "allowed": False,
                "approved_action": "ALERT_SOC_ANALYST",
                "reason": f"Safety safeguard: source IP {source_ip} belongs to a protected subnet; downgraded to analyst alert."
            }

    # 3. Confidence and risk thresholds for consequential actions
    if action in {"BLOCK_SOURCE_IP", "ISOLATE_SOURCE"}:
        if confidence < min_conf or behavioral_score < min_risk:
            return {
                "allowed": False,
                "approved_action": "ALERT_SOC_ANALYST",
                "reason": (
                    f"Threshold not met for {action} (confidence={confidence} < {min_conf} "
                    f"or risk={behavioral_score} < {min_risk}); queued for analyst review."
                )
            }

        if action in human_required and not operator_approved:
            return {
                "allowed": False,
                "approved_action": "PENDING_ANALYST_APPROVAL",
                "reason": f"Policy requires explicit SOC operator approval before executing '{action}'."
            }

    return {
        "allowed": True,
        "approved_action": action,
        "reason": "Passed allowlist, protected-asset, and confidence policy checks."
    }


def execute_response(
    policy_result: Dict[str, Any],
    source_ip: str,
    event_store: EventStore,
    simulation_mode: bool = True
) -> Dict[str, Any]:
    """
    Response Orchestrator:
    Executes only policy-approved actions with rollback metadata and full audit logging.
    Never executes arbitrary shell commands.
    """
    approved_action = policy_result.get("approved_action", "MONITOR_ONLY")
    execution_id = f"resp-{uuid.uuid4().hex[:10]}"
    ts = datetime.now(timezone.utc).isoformat()

    rollback_map = {
        "BLOCK_SOURCE_IP": f"UNBLOCK_SOURCE_IP:{source_ip}",
        "ISOLATE_SOURCE": f"RESTORE_NETWORK_SEGMENT:{source_ip}",
        "RATE_LIMIT_SOURCE": f"REMOVE_RATE_LIMIT:{source_ip}",
        "ROTATE_CANARY_CREDENTIALS": "REISSUE_CANARY_TOKEN"
    }

    result = {
        "execution_id": execution_id,
        "timestamp": ts,
        "action_executed": approved_action,
        "target": source_ip,
        "simulation_mode": simulation_mode,
        "status": "executed" if policy_result.get("allowed") else "queued_or_downgraded",
        "rollback_command": rollback_map.get(approved_action, "NONE"),
        "policy_reason": policy_result.get("reason", "")
    }

    event_store.log_audit(
        actor="response_orchestrator",
        action=approved_action,
        target=source_ip,
        status=result["status"],
        details=result
    )
    return result
