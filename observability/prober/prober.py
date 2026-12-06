"""Synthetic prober: send real requests, the way a user would, and export the results.

The gateway's own /health/readiness says "healthy" while every request fails
because Presidio is down. A health endpoint answers "is the process up?"; this
answers "does a request with personal data go through, masked?".

Probes (each exported as sia_probe_success{probe="..."}):

  gateway_e2e          chat request with an email in it, through the gateway, with
                       the prober's own virtual key. Success: HTTP 200, the
                       guardrail is reported as applied, and the email is not in
                       the answer.
  presidio_analyzer    the analyzer finds the email in a fixed text.
  presidio_anonymizer  the anonymizer masks a given span.
  ollama               the model server answers and serves the expected models.

Also exported: sia_gateway_readiness_ok (what the built-in health check claims,
to show the gap), sia_probe_pii_leaked (1 if the probe's email came back
unmasked). Standard library only: no dependencies to pin or patch.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GATEWAY = os.environ.get("GATEWAY_URL", "http://litellm:4000")
ANALYZER = os.environ.get("PRESIDIO_ANALYZER_URL", "http://presidio-analyzer:3000")
ANONYMIZER = os.environ.get("PRESIDIO_ANONYMIZER_URL", "http://presidio-anonymizer:3000")
OLLAMA = os.environ.get("OLLAMA_URL", "http://host.docker.internal:11434")
KEY = os.environ.get("PROBER_KEY", "")
MODEL = os.environ.get("PROBE_MODEL", "local-small")
EXPECTED_MODELS = [m for m in os.environ.get("EXPECTED_MODELS", "qwen3:1.7b,qwen3:4b-instruct").split(",") if m]
INTERVAL = int(os.environ.get("PROBE_INTERVAL_SECONDS", "30"))
E2E_INTERVAL = int(os.environ.get("E2E_INTERVAL_SECONDS", "60"))
PORT = int(os.environ.get("PORT", "9100"))

# A synthetic address: example.com is reserved for documentation.
PROBE_EMAIL = "probe.user@example.com"

state: dict[str, dict[str, float]] = {}
gauges: dict[str, float] = {"sia_gateway_readiness_ok": 0, "sia_probe_pii_leaked": 0}
lock = threading.Lock()


def http(method: str, url: str, body: dict | None = None, headers: dict | None = None, timeout: float = 15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


def probe_analyzer() -> tuple[bool, str]:
    code, _, text = http("POST", f"{ANALYZER}/analyze", {"text": f"contact {PROBE_EMAIL}", "language": "en"}, timeout=5)
    ok = code == 200 and any(r.get("entity_type") == "EMAIL_ADDRESS" for r in json.loads(text))
    return ok, f"HTTP {code}"


def probe_anonymizer() -> tuple[bool, str]:
    text = f"contact {PROBE_EMAIL}"
    span = {"start": 8, "end": 8 + len(PROBE_EMAIL), "score": 1.0, "entity_type": "EMAIL_ADDRESS"}
    code, _, out = http("POST", f"{ANONYMIZER}/anonymize", {"text": text, "analyzer_results": [span]}, timeout=5)
    ok = code == 200 and PROBE_EMAIL not in out and "<EMAIL_ADDRESS>" in out
    return ok, f"HTTP {code}"


def probe_ollama() -> tuple[bool, str]:
    code, _, text = http("GET", f"{OLLAMA}/api/tags", timeout=5)
    if code != 200:
        return False, f"HTTP {code}"
    served = {m["name"] for m in json.loads(text).get("models", [])}
    missing = [m for m in EXPECTED_MODELS if m not in served]
    return not missing, f"missing {missing}" if missing else "ok"


def probe_gateway_e2e() -> tuple[bool, str]:
    if not KEY:
        return False, "PROBER_KEY not set"
    code, headers, text = http(
        "POST",
        f"{GATEWAY}/v1/chat/completions",
        {
            "model": MODEL,
            "max_tokens": 20,
            "temperature": 0,
            "messages": [{"role": "user", "content": f"Repeat exactly: probe {PROBE_EMAIL}"}],
        },
        {"Authorization": f"Bearer {KEY}"},
        timeout=60,
    )
    applied = {k.lower(): v for k, v in headers.items()}.get("x-litellm-applied-guardrails", "")
    leaked = PROBE_EMAIL in text
    with lock:
        gauges["sia_probe_pii_leaked"] = 1 if leaked else 0
    ok = code == 200 and "presidio-pii" in applied and not leaked
    return ok, f"HTTP {code}, guardrails={applied or 'none'}, leaked={leaked}"


def probe_readiness() -> None:
    try:
        code, _, text = http("GET", f"{GATEWAY}/health/readiness", timeout=5)
        ok = code == 200 and json.loads(text).get("status") == "healthy"
    except (OSError, ValueError):
        ok = False
    with lock:
        gauges["sia_gateway_readiness_ok"] = 1 if ok else 0


def run(name: str, fn) -> None:
    started = time.monotonic()
    try:
        ok, detail = fn()
    except (OSError, ValueError, KeyError) as e:
        ok, detail = False, f"{type(e).__name__}: {e}"
    took = time.monotonic() - started
    with lock:
        s = state.setdefault(name, {"success": 0, "duration": 0, "last_success": 0, "ok_total": 0, "fail_total": 0})
        s["success"], s["duration"] = (1 if ok else 0), took
        if ok:
            s["last_success"] = time.time()
            s["ok_total"] += 1
        else:
            s["fail_total"] += 1
    if not ok:
        print(f"probe {name} failed: {detail}", flush=True)


def loop() -> None:
    last_e2e = 0.0
    while True:
        for name, fn in (("presidio_analyzer", probe_analyzer), ("presidio_anonymizer", probe_anonymizer), ("ollama", probe_ollama)):
            run(name, fn)
        probe_readiness()
        if time.monotonic() - last_e2e >= E2E_INTERVAL:
            last_e2e = time.monotonic()
            run("gateway_e2e", probe_gateway_e2e)
        time.sleep(INTERVAL)


def render() -> str:
    out = [
        "# HELP sia_probe_success 1 if the last run of the probe succeeded.",
        "# TYPE sia_probe_success gauge",
    ]
    with lock:
        snap = {k: dict(v) for k, v in state.items()}
        g = dict(gauges)
    out += [f'sia_probe_success{{probe="{n}"}} {s["success"]}' for n, s in snap.items()]
    out += ["# HELP sia_probe_duration_seconds Duration of the last run.", "# TYPE sia_probe_duration_seconds gauge"]
    out += [f'sia_probe_duration_seconds{{probe="{n}"}} {s["duration"]:.3f}' for n, s in snap.items()]
    out += ["# HELP sia_probe_last_success_timestamp_seconds Unix time of the last success.", "# TYPE sia_probe_last_success_timestamp_seconds gauge"]
    out += [f'sia_probe_last_success_timestamp_seconds{{probe="{n}"}} {s["last_success"]:.0f}' for n, s in snap.items()]
    out += ["# HELP sia_probe_runs_total Probe runs by result.", "# TYPE sia_probe_runs_total counter"]
    for n, s in snap.items():
        out += [f'sia_probe_runs_total{{probe="{n}",result="ok"}} {s["ok_total"]:.0f}', f'sia_probe_runs_total{{probe="{n}",result="fail"}} {s["fail_total"]:.0f}']
    out += [
        "# HELP sia_gateway_readiness_ok What the gateway's own /health/readiness claims (1 = healthy).",
        "# TYPE sia_gateway_readiness_ok gauge",
        f"sia_gateway_readiness_ok {g['sia_gateway_readiness_ok']:.0f}",
        "# HELP sia_probe_pii_leaked 1 if the probe's email came back unmasked from the gateway.",
        "# TYPE sia_probe_pii_leaked gauge",
        f"sia_probe_pii_leaked {g['sia_probe_pii_leaked']:.0f}",
    ]
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path not in ("/metrics", "/healthz"):
            self.send_error(404)
            return
        body = (render() if self.path == "/metrics" else "ok\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    print(f"prober: every {INTERVAL}s (end-to-end every {E2E_INTERVAL}s), metrics on :{PORT}/metrics", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
