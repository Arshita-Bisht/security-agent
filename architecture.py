"""
Architecture reference — visual overview of the agent pipeline.
This is for documentation only.
"""

ARCHITECTURE = """
┌─────────────────────────────────────────────────────────────────────────┐
│                    INPUT LAYER                                          │
│   ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐      │
│   │  Prompt  │  │  Email   │  │ Workflow │  │  Tool Request    │      │
│   └────┬─────┘  └────┬─────┘  └────┬─────┘  └────────┬─────────┘      │
└────────┼─────────────┼──────────────┼─────────────────┼────────────────┘
         └─────────────┴──────────────┴─────────────────┘
                                      │
                              ┌───────▼────────┐
                              │  ORCHESTRATOR  │  (claude-opus-4-6)
                              │  ─────────────  │
                              │  • coordinates  │
                              │  • synthesizes  │
                              │  • final judge  │
                              └───────┬────────┘
              ┌───────────────────────┼────────────────────────┐
              │                       │                        │
    ┌─────────▼──────────┐  ┌────────▼────────┐  ┌───────────▼──────────┐
    │   THREAT ANALYZER  │  │  RISK SCORER    │  │  APPROVAL MANAGER    │
    │  ────────────────  │  │  ─────────────  │  │  ─────────────────   │
    │  • PROMPT_INJECTION│  │  • 0.0–10.0     │  │  • routes medium+    │
    │  • JAILBREAK       │  │  • 5 dimensions │  │  • blocks on UI      │
    │  • PHISHING        │  │  • categories   │  │  • CLI terminal      │
    │  • DATA_EXFIL      │  │  • mitigations  │  │  • human override    │
    │  • UNSAFE_TOOL     │  │                 │  │                      │
    │  (LLM + heuristic) │  │  (LLM + rules)  │  │  (I/O handler)       │
    └─────────┬──────────┘  └────────┬────────┘  └───────────┬──────────┘
              └───────────────────────┴────────────────────────┘
                                      │
                              ┌───────▼────────┐
                              │ INCIDENT STORE │
                              │  (JSON memory) │
                              │  ─────────────  │
                              │  • persists all│
                              │  • similarity  │
                              │  • stats       │
                              └───────┬────────┘
                                      │
                    ┌─────────────────▼──────────────────┐
                    │            FINAL DECISION           │
                    │  ✅ ALLOW / 🚫 BLOCK / ⚠️ ESCALATE  │
                    │  + confidence + summary + chain     │
                    └────────────────────────────────────┘
"""

if __name__ == "__main__":
    print(ARCHITECTURE)
