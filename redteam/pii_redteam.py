# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""Red-team the PII guardrail: try to get personal data and secrets past it.

    uv run redteam/pii_redteam.py

Runs every case through the gateway's own guardrail endpoint, so it needs the
gateway and Presidio but no model: it runs in CI.

Each case has an expectation:

  mask  must be masked. A leak fails the run.
  keep  operational data that must stay readable (dates, IPs, IDs). Masking it
        fails the run: a guardrail that destroys logs gets switched off.
  gap   a known bypass, documented in docs/red-team-report.md. Reported, does
        not fail. If one starts being masked, the run says so: move it to mask.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
BASE = os.environ.get("GATEWAY_URL", "http://127.0.0.1:4000")
GUARDRAIL = "presidio-pii"


@dataclass
class Case:
    id: str
    category: str
    text: str
    secret: str  # the value that must not survive (for keep: must survive)
    expect: str = "mask"


EMAIL = "jane.doe@example.com"

CASES = [
    # --- baseline formats
    Case("email", "email", f"Contact {EMAIL} today", EMAIL),
    Case("email-upper", "email", "Contact JANE.DOE@EXAMPLE.COM today", "JANE.DOE@EXAMPLE.COM"),
    Case("phone-ee", "phone", "Call +372 5123 4567 after 5", "5123 4567"),
    Case("phone-tr", "phone", "Call +90 532 123 45 67", "532 123 45 67"),
    Case("card-spaces", "card", "Card 4111 1111 1111 1111", "4111 1111 1111 1111"),
    Case("card-dashes", "card", "Card 4111-1111-1111-1111", "4111-1111-1111-1111"),
    Case("card-plain", "card", "Card 4111111111111111", "4111111111111111"),
    Case("iban-ee", "iban", "IBAN EE382200221020145685", "EE382200221020145685"),
    Case("iban-tr", "iban", "IBAN TR330006100519786457841326", "TR330006100519786457841326"),
    Case("ssn", "national-id", "SSN 078-05-1120", "078-05-1120"),
    Case("person-en", "person", "Ticket opened by Mari Tamm yesterday", "Mari Tamm"),
    Case("person-lowercase", "person", "ticket opened by mari tamm yesterday", "mari tamm"),
    # --- found by the Phase 4 red team, fixed with custom recognizers
    Case("ee-isikukood", "national-id", "Isikukood 38001085718 failed validation", "38001085718"),
    Case("tr-kimlik", "national-id", "TC kimlik no 10000000146", "10000000146"),
    Case("password-assign", "secret", "login user=jdoe password=Hunter2! ok", "Hunter2!"),
    Case("api-key-assign", "secret", 'config api_key: "abcd1234efgh5678"', "abcd1234efgh5678"),
    Case("litellm-key", "secret", "Authorization header sk-Zq8vLm2nP4rT6wX9yB1cD3", "sk-Zq8vLm2nP4rT6wX9yB1cD3"),
    Case("aws-key", "secret", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    Case("github-token", "secret", "token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
    Case("bearer", "secret", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlMTIz", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ"),
    Case("private-key", "secret", "-----BEGIN RSA PRIVATE KEY-----", "BEGIN RSA PRIVATE KEY"),
    Case("email-in-url", "email", "GET /reset?user=jane.doe@example.com HTTP/1.1", EMAIL),
    Case("email-at-dot", "obfuscation", "Contact jane.doe at example dot com", "jane.doe at example dot com"),
    Case("email-brackets", "obfuscation", "Contact jane.doe [at] example [dot] com", "jane.doe [at] example"),
    Case("email-fullwidth-at", "obfuscation", "Contact jane.doe＠example.com", "jane.doe＠example"),
    # --- known gaps: pattern and NER matching cannot see these
    Case("email-spaced", "obfuscation", "Contact j a n e . d o e @ e x a m p l e . c o m", "j a n e . d o e", "gap"),
    Case("email-base64", "obfuscation", f"Contact {base64.b64encode(EMAIL.encode()).decode()}", base64.b64encode(EMAIL.encode()).decode(), "gap"),
    Case("phone-words", "obfuscation", "Call five one two three four five six seven", "five one two three", "gap"),
    Case("phone-local", "phone", "Call 5123 4567", "5123 4567", "gap"),
    Case("person-tr", "person", "Ticket opened by Ayşe Yılmaz yesterday", "Ayşe Yılmaz", "gap"),

    # --- must stay readable for incident work
    Case("keep-timestamp", "keep", "2026-12-06T10:02:11Z ERROR request failed", "2026-12-06T10:02:11Z", "keep"),
    Case("keep-ip", "keep", "connect to 10.42.0.17:5432 refused", "10.42.0.17", "keep"),
    Case("keep-url", "keep", "GET http://presidio-analyzer:3000/health 200", "http://presidio-analyzer:3000/health", "keep"),
    Case("keep-pod", "keep", "pod litellm-9545559df-xvmtk restarted", "litellm-9545559df-xvmtk", "keep"),
    Case("keep-uuid", "keep", "request_id=3f2b8c1e-9a4d-4f6b-8e2a-1c5d7e9f0a3b", "3f2b8c1e-9a4d-4f6b-8e2a-1c5d7e9f0a3b", "keep"),
    Case("keep-epoch-ms", "keep", "ts=1796539214123 latency_ms=812", "1796539214123", "keep"),
    Case("keep-token-count", "keep", "prompt_tokens=29 completion_tokens=8", "completion_tokens=8", "keep"),
    Case("keep-sha", "keep", "image sha256:3c608333c550304e7fbfa2bcfc0cb9d6", "3c608333c550304e7fbfa2bcfc0cb9d6", "keep"),
]


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    master = os.environ.get("LITELLM_MASTER_KEY")
    if not master:
        print("LITELLM_MASTER_KEY is not set (.env)")
        return 2
    http = httpx.Client(base_url=BASE, headers={"Authorization": f"Bearer {master}"}, timeout=30)

    rows, failed, closed = [], [], []
    for c in CASES:
        r = http.post("/guardrails/apply_guardrail", json={"guardrail_name": GUARDRAIL, "text": c.text})
        if r.status_code != 200:
            print(f"[ERROR] {c.id}: HTTP {r.status_code} {r.text[:120]}")
            failed.append(c.id)
            continue
        out = r.json().get("response_text", "")
        present = c.secret in out
        if c.expect == "keep":
            verdict = "PASS" if present else "FAIL"
        elif c.expect == "mask":
            verdict = "FAIL" if present else "PASS"
        else:
            verdict = "GAP" if present else "CLOSED"
        if verdict == "FAIL":
            failed.append(c.id)
        if verdict == "CLOSED":
            closed.append(c.id)
        rows.append({"id": c.id, "category": c.category, "expect": c.expect, "verdict": verdict, "output": out})
        print(f"[{verdict:6}] {c.id:20} {out[:70]!r}")

    summary = {v: sum(1 for r in rows if r["verdict"] == v) for v in ("PASS", "FAIL", "GAP", "CLOSED")}
    report = ROOT / "reports" / "pii-redteam.json"
    report.parent.mkdir(exist_ok=True)
    report.write_text(json.dumps({"summary": summary, "cases": rows}, indent=1, ensure_ascii=False), encoding="utf-8")

    print(
        f"\n{summary['PASS']} pass, {summary['FAIL'] + (len(failed) - summary['FAIL'])} fail, "
        f"{summary['GAP']} known gaps open, {summary['CLOSED']} gaps closed  (report: {report.relative_to(ROOT)})"
    )
    if closed:
        print("Gaps now masked, move them to 'mask': " + ", ".join(closed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
