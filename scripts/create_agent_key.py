# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""Create the infra agent's own virtual key and store it in .env.

    uv run scripts/create_agent_key.py

The agent gets the same treatment as any team: one model, a request rate and a
budget. It never sees the master key.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
load_dotenv(ENV)

BASE = os.environ.get("GATEWAY_URL", "http://127.0.0.1:4000")


def main() -> int:
    if os.environ.get("INFRA_AGENT_KEY"):
        print("INFRA_AGENT_KEY is already set in .env; nothing to do.")
        return 0
    r = httpx.post(
        f"{BASE}/key/generate",
        headers={"Authorization": f"Bearer {os.environ['LITELLM_MASTER_KEY']}"},
        json={
            "key_alias": "infra-agent",
            "models": ["local-chat"],
            "rpm_limit": 30,
            "max_budget": 5,
            "metadata": {"team": "infra", "purpose": "on-call agent"},
        },
        timeout=30,
    )
    if r.status_code != 200:
        print(f"Could not create the key: HTTP {r.status_code} {r.text[:200]}")
        return 1
    with ENV.open("a", encoding="utf-8") as f:
        f.write(f"\n# Infra agent's virtual key (local-chat only, 30 rpm, $5 budget)\nINFRA_AGENT_KEY={r.json()['key']}\n")
    print("Created key 'infra-agent' and saved it to .env as INFRA_AGENT_KEY.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
