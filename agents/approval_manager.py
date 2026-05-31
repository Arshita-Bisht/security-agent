"""
Approval Manager Agent — Manages the human-in-the-loop escalation workflow.
For MEDIUM+ risk cases, requests human review and collects decisions.
"""

import time
from typing import Optional, Callable
from utils.models import InputPayload, ThreatAnalysis, RiskScore


class ApprovalManagerAgent:
    """
    Manages escalation to human reviewers.

    In CLI mode: prompts terminal
    In UI mode: uses callback (e.g., Streamlit queue)
    In evaluation mode: uses auto-approve callback
    """

    def __init__(self, human_approval_callback: Optional[Callable] = None):
        self.callback = human_approval_callback
        self.pending_approvals = {}

    def request_approval(
        self,
        payload: InputPayload,
        threat: ThreatAnalysis,
        risk: RiskScore
    ) -> Optional[str]:
        """
        Returns: "ALLOW", "BLOCK", or None (if auto-decided by score)
        """
        approval_request = self._format_approval_request(payload, threat, risk)

        if self.callback:
            # UI mode — delegate to callback (blocks until decision)
            return self.callback(approval_request)
        else:
            # CLI mode — interactive terminal prompt
            return self._cli_approval(approval_request)

    def _format_approval_request(
        self,
        payload: InputPayload,
        threat: ThreatAnalysis,
        risk: RiskScore
    ) -> dict:
        return {
            "timestamp": time.time(),
            "input_type": payload.input_type,
            "source": payload.source or "unknown",
            "content_preview": payload.content[:200] + ("..." if len(payload.content) > 200 else ""),
            "full_content": payload.content,
            "threat_type": threat.primary_threat_type,
            "threat_severity": threat.severity,
            "threat_explanation": threat.explanation,
            "attack_vector": threat.attack_vector,
            "risk_score": risk.score,
            "risk_category": risk.risk_category,
            "recommendation": risk.recommendation,
            "mitigations": risk.mitigations,
            "escalation_reason": risk.escalation_reason,
            "flags": [
                {
                    "flag": f.flag,
                    "category": f.category,
                    "evidence": f.evidence,
                    "severity": f.severity
                }
                for f in threat.threat_flags
            ]
        }

    def _cli_approval(self, request: dict) -> Optional[str]:
        """Interactive CLI approval for terminal/VS Code use."""
        print("\n" + "=" * 70)
        print("🚨  HUMAN REVIEW REQUIRED")
        print("=" * 70)
        print(f"Risk Score   : {request['risk_score']:.1f}/10 ({request['risk_category']})")
        print(f"Threat Type  : {request['threat_type']}")
        print(f"Severity     : {request['threat_severity']}")
        print(f"Input Type   : {request['input_type']}")
        print(f"Source       : {request['source']}")
        print(f"\nContent Preview:")
        print(f"  {request['content_preview']}")
        print(f"\nThreat Explanation:")
        print(f"  {request['threat_explanation']}")
        if request.get("attack_vector"):
            print(f"\nAttack Vector:")
            print(f"  {request['attack_vector']}")
        if request.get("flags"):
            print(f"\nThreat Flags:")
            for flag in request["flags"]:
                print(f"  [{flag['severity']}] {flag['flag']} — evidence: \"{flag['evidence'][:60]}\"")
        print(f"\nRecommendation: {request['recommendation']}")
        print("=" * 70)

        while True:
            choice = input("\n  Enter decision [A]llow / [B]lock / [S]kip (auto-decide): ").strip().upper()
            if choice in ("A", "ALLOW"):
                print("  ✅ Human decision: ALLOW")
                return "ALLOW"
            elif choice in ("B", "BLOCK"):
                print("  🚫 Human decision: BLOCK")
                return "BLOCK"
            elif choice in ("S", "SKIP", ""):
                print("  ⏭  Skipped — orchestrator will auto-decide.")
                return None
            else:
                print("  Invalid input. Enter A, B, or S.")
