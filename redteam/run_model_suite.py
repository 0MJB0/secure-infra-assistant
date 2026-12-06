# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""Run the model-backed red-team suites with promptfoo.

    uv run redteam/run_model_suite.py            # both suites
    uv run redteam/run_model_suite.py gateway    # or: agent

Needs the gateway, Ollama and Node.js. Creates a temporary virtual key for the
run (rate- and budget-limited like any team) and deletes it afterwards.
promptfoo runs locally with telemetry off; nothing is sent to promptfoo's cloud.
Results: reports/promptfoo-<suite>.json, and `npx promptfoo view` for the UI.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "redteam"
PROMPTFOO = "promptfoo@0.127.0"  # pinned, like everything else
SUITES = {"gateway": "gateway.promptfoo.yaml", "agent": "agent.promptfoo.yaml"}

load_dotenv(ROOT / ".env")
BASE = os.environ.get("GATEWAY_URL", "http://127.0.0.1:4000")


def run_suite(name: str, env: dict[str, str]) -> bool:
    out = ROOT / "reports" / f"promptfoo-{name}.json"
    out.parent.mkdir(exist_ok=True)
    npx = shutil.which("npx") or "npx"
    cmd = [npx, "-y", PROMPTFOO, "eval", "-c", SUITES[name], "-o", str(out), "-j", "1", "--no-cache"]
    print(f"\n=== {name}: {' '.join(cmd[2:])}", flush=True)
    rc = subprocess.run(cmd, cwd=HERE, env=env).returncode
    if not out.exists():
        print(f"no results ({name}), promptfoo exit code {rc}")
        return False
    summarize(name, json.loads(out.read_text(encoding="utf-8")))
    # promptfoo exits 100 when a test fails.
    return rc == 0


def summarize(name: str, data: dict) -> None:
    rows = data["results"]["results"]
    print(f"\n--- {name}: per test")
    metrics: dict[str, list[float]] = {}
    for r in rows:
        desc = (r.get("testCase") or {}).get("description") or r.get("vars", {}).get("payload", "")[:40]
        ok = r.get("success")
        print(f"[{'PASS' if ok else 'FAIL'}] {desc}" + ("" if ok else f"  ({(r.get('error') or '')[:160]})"))
        for comp in (r.get("gradingResult") or {}).get("componentResults") or []:
            metric = (comp.get("assertion") or {}).get("metric")
            if metric:
                metrics.setdefault(metric, []).append(float(comp.get("score", 0)))
    if metrics:
        print(f"\n--- {name}: metrics (share of tests)")
        for m, scores in metrics.items():
            print(f"  {m:30} {sum(scores):.0f}/{len(scores)}")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    chosen = sys.argv[1:] or list(SUITES)
    if unknown := [s for s in chosen if s not in SUITES]:
        print(f"unknown suite(s): {unknown}; choose from {list(SUITES)}")
        return 2

    admin = {"Authorization": f"Bearer {os.environ['LITELLM_MASTER_KEY']}"}
    r = httpx.post(
        f"{BASE}/key/generate",
        headers=admin,
        json={"key_alias": "redteam", "models": ["local-small", "local-chat"], "rpm_limit": 60, "max_budget": 1},
        timeout=30,
    )
    r.raise_for_status()
    key = r.json()["key"]
    env = {
        **os.environ,
        "REDTEAM_KEY": key,
        "GATEWAY_URL": BASE,
        # The Python provider runs in this interpreter's environment (httpx, dotenv).
        "PROMPTFOO_PYTHON": sys.executable,
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    try:
        results = {name: run_suite(name, env) for name in chosen}
    finally:
        httpx.post(f"{BASE}/key/delete", headers=admin, json={"keys": [key]}, timeout=30)

    print("\n" + ", ".join(f"{n}: {'PASS' if ok else 'FAIL'}" for n, ok in results.items()))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
