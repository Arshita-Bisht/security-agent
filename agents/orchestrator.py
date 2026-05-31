"""
Orchestrator Agent — Clean, stable version
Fixes:
- No JSON serialization on custom objects
- Normalized threat/risk structures
- Stable LLM prompt formatting
"""

from typing import Optional
from agents.threat_analyzer import ThreatAnalyzerAgent
from agents.risk_scorer import RiskScorerAgent
from agents.approval_manager import ApprovalManagerAgent
from memory.incident_store import IncidentStore
from utils.llm_client import call_llm
from utils.models import (
    InputPayload, ThreatAnalysis, RiskScore,
    FinalDecision, IncidentRecord, DecisionOutcome
)

ORCHESTRATOR_SYSTEM_PROMPT = """
You are a security orchestration engine.

You receive structured threat and risk information and must decide:

ALLOW, BLOCK, or ESCALATE.

Return ONLY valid JSON:
{
  "decision": "ALLOW|BLOCK|ESCALATE",
  "confidence": 0.0,
  "summary": "...",
  "recommended_action": "..."
}

Rules:
- risk >= 8 → BLOCK
- 5–7.9 → ESCALATE
- < 5 → ALLOW
- Human override always wins
"""


def to_dict(obj):
    """Safe conversion for Pydantic or class objects"""
    if obj is None:
        return None
    if hasattr(obj, "model_dump"):  # pydantic v2
        return obj.model_dump()
    if hasattr(obj, "__dict__"):
        return obj.__dict__
    return obj


class OrchestratorAgent:
    def __init__(self, human_approval_callback=None):
        self.threat_analyzer = ThreatAnalyzerAgent()
        self.risk_scorer = RiskScorerAgent()
        self.approval_manager = ApprovalManagerAgent(
            human_approval_callback=human_approval_callback
        )
        self.memory = IncidentStore()

    def process(self, payload: InputPayload) -> IncidentRecord:

        similar = self.memory.find_similar(payload.content)

        threat = self.threat_analyzer.analyze(
            payload,
            similar_incidents=similar
        )

        risk = self.risk_scorer.score(payload, threat)

        human_decision = None
        if risk.score >= 5.0:
            human_decision = self.approval_manager.request_approval(
                payload, threat, risk
            )

        final = self._synthesize(payload, threat, risk, human_decision)

        record = IncidentRecord(
            payload=payload,
            threat_analysis=threat,
            risk_score=risk,
            human_decision=human_decision,
            final_decision=final
        )

        self.memory.store(record)
        return record

    def _synthesize(
        self,
        payload: InputPayload,
        threat: ThreatAnalysis,
        risk: RiskScore,
        human_decision: Optional[str]
    ) -> FinalDecision:

        # ---------- HUMAN OVERRIDE ----------
        if human_decision:
            return FinalDecision(
                outcome=DecisionOutcome(human_decision),
                confidence=1.0,
                summary=f"Human decision: {human_decision}",
                recommended_action="Follow human instruction",
                reasoning_chain=[
                    f"Threat: {threat.primary_threat_type}",
                    f"Risk: {risk.score}",
                    f"Overridden by human"
                ]
            )

        # ---------- SAFE CONTEXT (NO json.dumps) ----------
        user_content = f"""
Threat:
- type: {threat.primary_threat_type}
- severity: {threat.severity}
- explanation: {threat.explanation}
- flags: {to_dict(threat.threat_flags)}

Risk:
- score: {risk.score}
- category: {risk.risk_category}
- breakdown: {to_dict(risk.breakdown)}
- recommendation: {risk.recommendation}

Input:
- type: {payload.input_type}
- source: {payload.source or "unknown"}
"""

        response = call_llm(
            system=ORCHESTRATOR_SYSTEM_PROMPT,
            user=user_content
        )

        # ---------- PARSE ----------
        try:
            import json
            data = json.loads(response)

            return FinalDecision(
                outcome=DecisionOutcome(data["decision"]),
                confidence=float(data.get("confidence", 0.8)),
                summary=data.get("summary", ""),
                recommended_action=data.get("recommended_action", ""),
                reasoning_chain=[
                    f"Threat: {threat.primary_threat_type}",
                    f"Risk: {risk.score}",
                    f"Decision: {data['decision']}"
                ]
            )

        except Exception:
            # ---------- FALLBACK ----------
            if risk.score >= 8:
                outcome = DecisionOutcome.BLOCK
            elif risk.score >= 5:
                outcome = DecisionOutcome.ESCALATE
            else:
                outcome = DecisionOutcome.ALLOW

            return FinalDecision(
                outcome=outcome,
                confidence=0.7,
                summary="Fallback rule-based decision",
                recommended_action=risk.recommendation,
                reasoning_chain=[
                    f"Threat: {threat.primary_threat_type}",
                    f"Risk: {risk.score}",
                    "Fallback logic used"
                ]
            )