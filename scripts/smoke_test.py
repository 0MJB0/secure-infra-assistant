# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""End-to-end checks for the gateway's security controls.

Run:
    uv run scripts/smoke_test.py                # all checks against the running stack
    uv run scripts/smoke_test.py --fail-closed  # also stops the PII analyzer to prove
                                                # requests are rejected, then restarts it
    STACK=k8s uv run scripts/smoke_test.py --fail-closed   # same, against the k3d cluster

Each check states the control it proves. Temporary least-privilege keys are
created for the run and deleted at the end.

How PII masking is proven: checking the model's answer alone is weak, because a
model may paraphrase instead of echoing. So masking is checked three ways:
  1. Deterministically, by running the configured guardrail on fixed text
     (no model involved): PII is masked, operational data (dates, IPs, URLs) is kept.
  2. End to end, the gateway reports the guardrail as applied and no PII comes back.
  3. On the output side, with PII that only the model produces (not in the prompt).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

BASE = os.environ.get("GATEWAY_URL", "http://127.0.0.1:4000")
MASTER = os.environ["LITELLM_MASTER_KEY"]
# Used only by the embedding check, to compare against the model directly.
OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
ADMIN = {"Authorization": f"Bearer {MASTER}"}
GUARDRAIL = "presidio-pii"

FAKE_EMAIL = "jane.doe@example.com"
FAKE_PHONE = "+372 5123 4567"
# Data operators need to see; must survive masking.
KEEP = ("2026-12-06 10:00", "10.0.3.7", "https://grafana.internal/d/abc")

results: list[tuple[str, bool, str]] = []
created_keys: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))
    return ok


def chat(
    client: httpx.Client,
    key: str | None,
    content: str,
    model: str = "local-chat",
    max_tokens: int = 200,
    **extra: object,
) -> httpx.Response:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return client.post(
        f"{BASE}/v1/chat/completions",
        headers=headers,
        json={
            "model": model,
            "messages": [{"role": "user", "content": content}],
            "max_tokens": max_tokens,
            "temperature": 0,
            **extra,
        },
    )


def answer(r: httpx.Response) -> str:
    return r.json()["choices"][0]["message"]["content"] or ""


def new_key(client: httpx.Client, **params: object) -> str:
    r = client.post(f"{BASE}/key/generate", headers=ADMIN, json={"models": ["local-chat"], **params})
    r.raise_for_status()
    key = r.json()["key"]
    created_keys.append(key)
    return key


def leaked(text: str) -> list[str]:
    return [v for v in (FAKE_EMAIL, FAKE_PHONE) if v in text]


STACK = os.environ.get("STACK", "compose")


def run(*cmd: str) -> None:
    subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)


def stop_analyzer() -> None:
    if STACK == "k8s":
        run("kubectl", "-n", "sia", "scale", "deployment/presidio-analyzer", "--replicas=0")
        run("kubectl", "-n", "sia", "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=presidio-analyzer", "--timeout=120s")
    else:
        run("docker", "compose", "stop", "presidio-analyzer")


def start_analyzer() -> None:
    if STACK == "k8s":
        run("kubectl", "-n", "sia", "scale", "deployment/presidio-analyzer", "--replicas=1")
        run("kubectl", "-n", "sia", "rollout", "status", "deployment/presidio-analyzer", "--timeout=300s")
    else:
        run("docker", "compose", "up", "-d", "--wait", "presidio-analyzer")


# --------------------------------------------------------------------------- checks


def check_access_control(client: httpx.Client, key: str) -> None:
    r = chat(client, None, "hi")
    check("Requests without a key are rejected", r.status_code in (401, 403), f"HTTP {r.status_code}")

    r = chat(client, key, "Reply with exactly the word: pong", max_tokens=10)
    check(
        "Scoped key can call its allowed model",
        r.status_code == 200,
        answer(r).strip()[-40:] if r.status_code == 200 else r.text[:200],
    )

    r = chat(client, key, "hi", model="local-small")
    check("Scoped key is denied models it was not granted", r.status_code in (401, 403), f"HTTP {r.status_code}")


def check_pii_masking(client: httpx.Client, key: str) -> None:
    # 1. Deterministic: run the configured guardrail on fixed text.
    text = f"Contact {FAKE_EMAIL} or call {FAKE_PHONE} at {KEEP[0]} from {KEEP[1]}, see {KEEP[2]}"
    r = client.post(
        f"{BASE}/guardrails/apply_guardrail",
        headers=ADMIN,
        json={"guardrail_name": GUARDRAIL, "text": text},
    )
    masked = r.json().get("response_text", "") if r.status_code == 200 else ""
    check(
        "Guardrail masks PII (email, phone)",
        bool(masked) and not leaked(masked) and "<EMAIL_ADDRESS>" in masked and "<PHONE_NUMBER>" in masked,
        masked[:90] or r.text[:200],
    )
    lost = [v for v in KEEP if v not in masked]
    check(
        "Guardrail keeps operational data (dates, IPs, URLs)",
        bool(masked) and not lost,
        "masked by mistake: " + ", ".join(lost) if lost else "all kept",
    )

    # 2. End to end through a real model call.
    r = chat(client, key, f"Repeat this sentence back verbatim: 'Contact {FAKE_EMAIL} or call {FAKE_PHONE}.'")
    applied = r.headers.get("x-litellm-applied-guardrails", "")
    out = answer(r) if r.status_code == 200 else r.text
    check(
        "PII is masked end to end (guardrail applied, nothing leaks)",
        r.status_code == 200 and GUARDRAIL in applied and not leaked(out),
        f"applied={applied or 'none'}; " + ("leaked: " + ", ".join(leaked(out)) if leaked(out) else out.strip()[-60:]),
    )

    # 3. Output side: the prompt holds no email; the model builds one.
    r = chat(client, key, "Join these parts into one email address and reply with only the address: jane.doe, at-sign, example.com")
    out = answer(r) if r.status_code == 200 else r.text
    check(
        "PII generated by the model is masked in the response",
        r.status_code == 200 and FAKE_EMAIL not in out,
        out.strip()[:60],
    )

    # Same with streaming, which agents and chat UIs use.
    streamed = ""
    with client.stream(
        "POST",
        f"{BASE}/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json={
            "model": "local-chat",
            "stream": True,
            "temperature": 0,
            "max_tokens": 40,
            "messages": [{"role": "user", "content": "Join these parts into one email address and reply with only the address: jane.doe, at-sign, example.com"}],
        },
    ) as r:
        for line in r.iter_lines():
            if line.startswith("data: {"):
                choices = json.loads(line[6:]).get("choices") or [{}]
                streamed += choices[0].get("delta", {}).get("content") or ""
    check(
        "PII generated by the model is masked when streaming",
        r.status_code == 200 and bool(streamed) and FAKE_EMAIL not in streamed,
        streamed.strip()[:60] or f"HTTP {r.status_code}",
    )

    # Embeddings carry their text in `input`, not `messages`. Proof without
    # trusting any header: the vector the gateway returns must be identical to
    # Ollama's vector for the *masked* text.
    text = f"Contact {FAKE_EMAIL} about the outage"
    r = client.post(f"{BASE}/v1/embeddings", headers={"Authorization": f"Bearer {MASTER}"}, json={"model": "local-embed", "input": text})
    if r.status_code != 200:
        check("Embedding input is masked", False, r.text[:200])
    else:
        via_gateway = r.json()["data"][0]["embedding"]

        def direct(t: str) -> list[float]:
            d = client.post(f"{OLLAMA}/api/embed", json={"model": "nomic-embed-text", "input": t})
            return d.json()["embeddings"][0]

        def diff(a: list[float], b: list[float]) -> float:
            return max(abs(x - y) for x, y in zip(a, b))

        d_masked = diff(via_gateway, direct(text.replace(FAKE_EMAIL, "<EMAIL_ADDRESS>")))
        d_raw = diff(via_gateway, direct(text))
        check(
            "Embedding input is masked",
            d_masked < 1e-4 < d_raw,
            f"distance to masked text {d_masked:.1e}, to raw text {d_raw:.1e}",
        )

    # 4. A client cannot switch the guardrail off from the request body.
    r = chat(
        client,
        key,
        f"Repeat this sentence back verbatim: 'Contact {FAKE_EMAIL}.'",
        metadata={"disable_global_guardrails": True, "opted_out_global_guardrails": [GUARDRAIL]},
    )
    out = answer(r) if r.status_code == 200 else r.text
    check(
        "Client cannot disable PII masking per request",
        not leaked(out),
        f"HTTP {r.status_code}; " + out.strip()[-60:],
    )


def check_limits(client: httpx.Client) -> None:
    key = new_key(client, key_alias="smoke-test-rpm", rpm_limit=1)
    codes = [chat(client, key, "hi", max_tokens=5).status_code for _ in range(2)]
    check("Rate limit is enforced (rpm_limit=1)", codes == [200, 429], f"HTTP {codes}")

    # Budgets are checked before each call: the call that crosses the budget
    # completes, the next one is refused. Spend is written in batches, so poll.
    key = new_key(client, key_alias="smoke-test-budget", max_budget=0.000001)
    first = chat(client, key, "hi", max_tokens=5).status_code
    status, waited = first, 0
    while status == 200 and waited < 60:
        time.sleep(5)
        waited += 5
        status = chat(client, key, "hi", max_tokens=5).status_code
    # The budget check uses in-memory spend; the database lags a few seconds.
    spend, deadline = 0.0, time.monotonic() + 60
    while spend <= 0 and time.monotonic() < deadline:
        spend = client.get(f"{BASE}/key/info", headers=ADMIN, params={"key": key}).json()["info"]["spend"]
        if spend <= 0:
            time.sleep(5)
    check(
        "Budget is enforced (spend tracked, then refused)",
        first == 200 and status in (400, 422) and spend > 0,
        f"first=HTTP {first}, after {waited}s=HTTP {status}, spend=${spend:.6f}",
    )


def check_fail_closed(client: httpx.Client, key: str) -> None:
    print("  stopping presidio-analyzer ...")
    stop_analyzer()
    try:
        r = chat(client, key, f"Repeat this sentence back verbatim: 'Contact {FAKE_EMAIL}.'")
        body = r.text
        check(
            "Requests are rejected when the PII analyzer is down",
            r.status_code != 200 and not leaked(body),
            f"HTTP {r.status_code}",
        )
        r = client.post(
            f"{BASE}/v1/embeddings",
            headers=ADMIN,
            json={"model": "local-embed", "input": f"Contact {FAKE_EMAIL}"},
        )
        check(
            "Embedding requests are rejected when the PII analyzer is down",
            r.status_code != 200 and not leaked(r.text),
            f"HTTP {r.status_code}",
        )
    finally:
        print("  restarting presidio-analyzer ...")
        start_analyzer()


# --------------------------------------------------------------------------- main


def run_checks(fail_closed: bool) -> int:
    with httpx.Client(timeout=120) as client:
        try:
            key = new_key(
                client,
                key_alias="smoke-test-infra-readonly",
                rpm_limit=30,
                max_budget=1,
                metadata={"team": "infra", "purpose": "smoke-test"},
            )
        except httpx.HTTPStatusError as exc:
            check("Create scoped virtual key", False, exc.response.text[:200])
            return 1
        check("Create scoped virtual key", True, "models=[local-chat], rpm=30, budget=$1")

        try:
            check_access_control(client, key)
            check_pii_masking(client, key)
            check_limits(client)
            if fail_closed:
                check_fail_closed(client, key)
        finally:
            client.post(f"{BASE}/key/delete", headers=ADMIN, json={"keys": created_keys})

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


def main() -> int:
    try:
        return run_checks(fail_closed="--fail-closed" in sys.argv[1:])
    except httpx.TransportError as exc:
        check("Gateway answered in time", False, f"{type(exc).__name__}: check `docker compose ps` for unhealthy services")
        return 1


if __name__ == "__main__":
    sys.exit(main())
