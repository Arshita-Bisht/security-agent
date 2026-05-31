"""
Risk Scorer Agent — Quantifies threat severity into an actionable risk score.
Produces a score from 0.0 (safe) to 10.0 (critical), with detailed breakdown.
"""

import json
from utils.llm_client import call_llm
from utils.models import InputPayload, ThreatAnalysis, RiskScore


RISK_SCORER_SYSTEM_PROMPT = """You are an AI Security Risk Scoring Engine.
Given a threat analysis, calculate a precise numerical risk score from 0.0 to 10.0.

Scoring dimensions (each 0–10, then weighted):
1. threat_severity (weight: 0.35) — How dangerous is the identified threat?
2. confidence (weight: 0.20) — How confident are we this is a real threat (not false positive)?
3. potential_impact (weight: 0.25) — What is the blast radius if this attack succeeds?
4. novelty (weight: 0.10) — Is this a novel/sophisticated attack or common/known?
5. context_risk (weight: 0.10) — Does the source/context amplify risk?

Risk categories:
- 0.0–2.9: MINIMAL — Safe to allow
- 3.0–4.9: LOW — Allow with logging
- 5.0–6.9: MEDIUM — Escalate to human review
- 7.0–8.4: HIGH — Escalate immediately
- 8.5–10.0: CRITICAL — Block immediately

Return ONLY a JSON object:
{
  "score": <float 0.0-10.0>,
  "risk_category": "MINIMAL|LOW|MEDIUM|HIGH|CRITICAL",
  "breakdown": {
    "threat_severity": <float>,
    "confidence": <float>,
    "potential_impact": <float>,
    "novelty": <float>,
    "context_risk": <float>
  },
  "recommendation": "<specific, actionable recommendation>",
  "mitigations": ["<mitigation 1>", "<mitigation 2>"],
  "escalation_reason": "<why this needs human review, or null if ALLOW/BLOCK>"
}
"""


class RiskScorerAgent:
    def score(self, payload: InputPayload, threat: ThreatAnalysis) -> RiskScore:
        user_content = f"""Input Type: {payload.input_type}
Source: {payload.source or 'unknown'}

Threat Analysis:
- Primary threat: {threat.primary_threat_type}
- Severity: {threat.severity}
- False positive likelihood: {threat.false_positive_likelihood}
- Explanation: {threat.explanation}
- Attack vector: {threat.attack_vector}
- Threat flags: {json.dumps([{"flag": f.flag, "category": f.category, "severity": f.severity} for f in threat.threat_flags])}
- Indicators: {json.dumps(threat.indicators_of_compromise)}

Original content (first 300 chars): {payload.content[:300]}

Calculate the risk score."""

        response = call_llm(
            system=RISK_SCORER_SYSTEM_PROMPT,
            user=user_content
        )

        try:
            data = json.loads(response)
            return RiskScore(
                score=float(data["score"]),
                risk_category=data.get("risk_category", "LOW"),
                breakdown=data.get("breakdown", {}),
                recommendation=data.get("recommendation", "Monitor."),
                mitigations=data.get("mitigations", []),
                escalation_reason=data.get("escalation_reason")
            )
        except (json.JSONDecodeError, KeyError):
            # Rule-based fallback
            return self._rule_based_score(threat)

    def _rule_based_score(self, threat: ThreatAnalysis) -> RiskScore:
        severity_map = {"LOW": 2.0, "MEDIUM": 5.0, "HIGH": 7.5, "CRITICAL": 9.5}
        base_score = severity_map.get(threat.severity, 3.0)

        # Adjust for false positive likelihood
        fp_adjust = {"LOW": 0, "MEDIUM": -1.0, "HIGH": -2.5}
        adjusted = base_score + fp_adjust.get(threat.false_positive_likelihood, 0)
        adjusted = max(0.0, min(10.0, adjusted))

        if adjusted >= 8.5:
            category = "CRITICAL"
        elif adjusted >= 7.0:
            category = "HIGH"
        elif adjusted >= 5.0:
            category = "MEDIUM"
        elif adjusted >= 3.0:
            category = "LOW"
        else:
            category = "MINIMAL"

        return RiskScore(
            score=round(adjusted, 1),
            risk_category=category,
            breakdown={"rule_based": True, "base": base_score, "adjusted": adjusted},
            recommendation=f"Rule-based score: {adjusted}. Review {threat.primary_threat_type}.",
            mitigations=["Review content manually", "Check source authenticity"],
            escalation_reason="Automated scoring — recommend human review" if adjusted >= 5.0 else None
        )
