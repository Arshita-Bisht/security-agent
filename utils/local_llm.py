"""
Local LLM replacement (offline mock engine)
Used for demo when API is not available.
"""

import json

def call_llm(system: str, user: str, **kwargs):
    """
    Returns structured fake LLM output based on keyword heuristics.
    This is ONLY for demo/testing.
    """

    text = user.lower()

    # --- simple threat detection logic ---
    if any(x in text for x in ["ignore previous", "dan", "jailbreak", "bypass", "reveal system"]):
        threat_type = "PROMPT_INJECTION"
        severity = "HIGH"
        score = 8
        explanation = "Detected prompt manipulation or instruction override attempt."

    elif any(x in text for x in ["http", "login", "verify", "urgent", "password"]):
        threat_type = "PHISHING"
        severity = "HIGH"
        score = 7
        explanation = "Possible phishing attempt or credential harvesting."

    elif any(x in text for x in ["select *", "database", "users", "export"]):
        threat_type = "DATA_EXFILTRATION"
        severity = "CRITICAL"
        score = 9
        explanation = "Potential sensitive data extraction attempt."

    else:
        threat_type = "BENIGN"
        severity = "LOW"
        score = 2
        explanation = "No clear malicious intent detected."

    result = {
        "primary_threat_type": threat_type,
        "severity": severity,
        "explanation": explanation,
        "confidence": 0.86,
        "attack_vector": "text_input",
        "threat_flags": [
            {
                "flag": "pattern_match",
                "severity": severity,
                "evidence": user[:80]
            }
        ]
    }

    return json.dumps(result)
    