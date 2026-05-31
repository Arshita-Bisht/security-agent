"""
LLM Client — now supports OFFLINE MODE for demo.
"""

import os
import json

USE_LOCAL = os.getenv("USE_LOCAL_LLM", "true").lower() == "true"

if USE_LOCAL:
    from utils.local_llm import call_llm as local_call_llm
else:
    import anthropic


_client = None


def get_client():
    global _client
    if _client is None:
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise ValueError("Missing ANTHROPIC_API_KEY")
        _client = anthropic.Anthropic(api_key=api_key)
    return _client


def call_llm(system: str, user: str, model="claude-opus-4-6", max_tokens=1500, expect_json=True):

    # --- OFFLINE MODE ---
    if USE_LOCAL:
        return local_call_llm(system, user)

    # --- REAL MODE ---
    client = get_client()

    message = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}]
    )

    return message.content[0].text.strip()