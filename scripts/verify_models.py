# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27"]
# ///
"""Check that Ollama serves exactly the model weights the platform was tested with.

    uv run scripts/verify_models.py

Container images are pinned by digest; models were pinned by tag only, and a
tag can move: `ollama pull qwen3:1.7b` may fetch different weights. This
compares the digests Ollama reports with litellm/models.lock.json
(OWASP LLM03, supply chain).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "litellm" / "models.lock.json"
OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")


def main() -> int:
    lock = {k: v for k, v in json.loads(LOCK.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    served = {m["name"]: m["digest"] for m in httpx.get(f"{OLLAMA}/api/tags", timeout=10).json()["models"]}
    bad = 0
    for name, digest in lock.items():
        got = served.get(name)
        if got == digest:
            print(f"[PASS] {name:26} {digest[:12]}")
        else:
            bad += 1
            print(f"[FAIL] {name:26} expected {digest[:12]}, Ollama has {got[:12] if got else 'nothing'}")
    print(f"\n{len(lock) - bad}/{len(lock)} models match the lock file")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
