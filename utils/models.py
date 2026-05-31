"""
Shared data models for the Security Agent pipeline.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum
import uuid
import time


class DecisionOutcome(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


@dataclass
class InputPayload:
    content: str
    input_type: str  # "prompt", "email", "workflow", "tool_request"
    source: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)


@dataclass
class ThreatFlag:
    flag: str
    category: str
    evidence: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL


@dataclass
class ThreatAnalysis:
    primary_threat_type: str
    threat_flags: List[ThreatFlag]
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    explanation: str
    attack_vector: str
    false_positive_likelihood: str  # LOW, MEDIUM, HIGH
    indicators_of_compromise: List[str]


@dataclass
class RiskScore:
    score: float  # 0.0 – 10.0
    risk_category: str  # MINIMAL, LOW, MEDIUM, HIGH, CRITICAL
    breakdown: Dict[str, Any]
    recommendation: str
    mitigations: List[str]
    escalation_reason: Optional[str] = None


@dataclass
class FinalDecision:
    outcome: DecisionOutcome
    confidence: float
    summary: str
    recommended_action: str
    reasoning_chain: List[str]


@dataclass
class IncidentRecord:
    payload: InputPayload
    threat_analysis: ThreatAnalysis
    risk_score: RiskScore
    final_decision: FinalDecision
    human_decision: Optional[str] = None
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "payload": {
                "id": self.payload.id,
                "content": self.payload.content,
                "input_type": self.payload.input_type,
                "source": self.payload.source,
            },
            "threat_analysis": {
                "primary_threat_type": self.threat_analysis.primary_threat_type,
                "severity": self.threat_analysis.severity,
                "explanation": self.threat_analysis.explanation,
                "attack_vector": self.threat_analysis.attack_vector,
                "false_positive_likelihood": self.threat_analysis.false_positive_likelihood,
                "indicators_of_compromise": self.threat_analysis.indicators_of_compromise,
                "threat_flags": [
                    {
                        "flag": f.flag,
                        "category": f.category,
                        "evidence": f.evidence,
                        "severity": f.severity
                    }
                    for f in self.threat_analysis.threat_flags
                ]
            },
            "risk_score": {
                "score": self.risk_score.score,
                "risk_category": self.risk_score.risk_category,
                "breakdown": self.risk_score.breakdown,
                "recommendation": self.risk_score.recommendation,
                "mitigations": self.risk_score.mitigations,
                "escalation_reason": self.risk_score.escalation_reason,
            },
            "human_decision": self.human_decision,
            "final_decision": {
                "outcome": self.final_decision.outcome.value,
                "confidence": self.final_decision.confidence,
                "summary": self.final_decision.summary,
                "recommended_action": self.final_decision.recommended_action,
                "reasoning_chain": self.final_decision.reasoning_chain,
            }
        }
