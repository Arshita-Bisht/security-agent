"""
Incident Store — Persistent memory of past security incidents.
Uses a local JSON file for storage (no external dependencies).
"""

import json
import os
import time
from typing import List, Optional
from utils.models import IncidentRecord


STORE_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "incidents.json")


class IncidentStore:
    def __init__(self, path: str = STORE_PATH):
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._records: List[dict] = self._load()

    def _load(self) -> List[dict]:
        if os.path.exists(self.path):
            try:
                with open(self.path, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return []
        return []

    def _save(self):
        with open(self.path, "w") as f:
            json.dump(self._records, f, indent=2)

    def store(self, record: IncidentRecord):
        self._records.append(record.to_dict())
        self._save()

    def find_similar(self, content: str, top_k: int = 3) -> List[IncidentRecord]:
        """
        Simple keyword similarity — finds past incidents with overlapping words.
        In production you'd use vector embeddings.
        """
        if not self._records:
            return []

        content_words = set(content.lower().split())
        scored = []

        for r in self._records[-50:]:  # Only look at last 50 for speed
            past_content = r.get("payload", {}).get("content", "")
            past_words = set(past_content.lower().split())
            overlap = len(content_words & past_words)
            if overlap > 2:
                scored.append((overlap, r))

        scored.sort(key=lambda x: x[0], reverse=True)
        results = []
        for _, r in scored[:top_k]:
            results.append(self._dict_to_record(r))
        return results

    def get_all(self) -> List[dict]:
        return list(reversed(self._records))  # Most recent first

    def get_stats(self) -> dict:
        total = len(self._records)
        if total == 0:
            return {"total": 0, "allow": 0, "block": 0, "escalate": 0, "threat_breakdown": {}}

        outcomes = {"ALLOW": 0, "BLOCK": 0, "ESCALATE": 0}
        threat_breakdown = {}

        for r in self._records:
            outcome = r.get("final_decision", {}).get("outcome", "UNKNOWN")
            outcomes[outcome] = outcomes.get(outcome, 0) + 1

            threat = r.get("threat_analysis", {}).get("primary_threat_type", "UNKNOWN")
            threat_breakdown[threat] = threat_breakdown.get(threat, 0) + 1

        return {
            "total": total,
            "allow": outcomes.get("ALLOW", 0),
            "block": outcomes.get("BLOCK", 0),
            "escalate": outcomes.get("ESCALATE", 0),
            "threat_breakdown": threat_breakdown
        }

    def clear(self):
        self._records = []
        self._save()

    def _dict_to_record(self, r: dict) -> "IncidentRecord":
        """Convert stored dict back to IncidentRecord (lightweight version for display)."""
        from utils.models import (
            InputPayload, ThreatAnalysis, RiskScore,
            FinalDecision, ThreatFlag, DecisionOutcome
        )

        payload = InputPayload(
            content=r["payload"]["content"],
            input_type=r["payload"]["input_type"],
            source=r["payload"].get("source"),
            id=r["payload"]["id"]
        )

        flags = [
            ThreatFlag(
                flag=f["flag"],
                category=f["category"],
                evidence=f["evidence"],
                severity=f["severity"]
            )
            for f in r["threat_analysis"].get("threat_flags", [])
        ]

        threat = ThreatAnalysis(
            primary_threat_type=r["threat_analysis"]["primary_threat_type"],
            threat_flags=flags,
            severity=r["threat_analysis"]["severity"],
            explanation=r["threat_analysis"]["explanation"],
            attack_vector=r["threat_analysis"].get("attack_vector", ""),
            false_positive_likelihood=r["threat_analysis"].get("false_positive_likelihood", "LOW"),
            indicators_of_compromise=r["threat_analysis"].get("indicators_of_compromise", [])
        )

        risk = RiskScore(
            score=r["risk_score"]["score"],
            risk_category=r["risk_score"]["risk_category"],
            breakdown=r["risk_score"].get("breakdown", {}),
            recommendation=r["risk_score"]["recommendation"],
            mitigations=r["risk_score"].get("mitigations", [])
        )

        decision = FinalDecision(
            outcome=DecisionOutcome(r["final_decision"]["outcome"]),
            confidence=r["final_decision"]["confidence"],
            summary=r["final_decision"]["summary"],
            recommended_action=r["final_decision"]["recommended_action"],
            reasoning_chain=r["final_decision"].get("reasoning_chain", [])
        )

        return IncidentRecord(
            payload=payload,
            threat_analysis=threat,
            risk_score=risk,
            final_decision=decision,
            human_decision=r.get("human_decision"),
            id=r["id"],
            timestamp=r.get("timestamp", 0)
        )
