# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""Checks for the monitoring stack (compose, --profile observability).

    uv run scripts/observability_test.py           # configuration, privacy, access
    uv run scripts/observability_test.py --fault   # also stops Presidio and waits for the
                                                   # alert, the agent and the recovery (~4 min)

Alert rule logic itself is unit-tested with promtool (observability/prometheus/rules_test.yml).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
load_dotenv(ROOT / ".env")

from infra_agent import degraded_report  # noqa: E402
from tools import DockerComposeBackend, ToolExecutor, fetch_alerts, unwrap  # noqa: E402

GATEWAY = "http://127.0.0.1:4000"
PROM = "http://127.0.0.1:9090"
AM = "http://127.0.0.1:9093"
GRAFANA = "http://127.0.0.1:3000"
MONITORING = ("prometheus", "alertmanager", "grafana", "prober")

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def promq(q: str) -> list[dict[str, Any]]:
    return httpx.get(f"{PROM}/api/v1/query", params={"query": q}, timeout=10).json()["data"]["result"]


def compose(*args: str) -> str:
    return subprocess.run(
        ["docker", "compose", "--profile", "observability", *args], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout


def wait_for(what: str, cond: Callable[[], Any], timeout: int) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            got = cond()
            if got:
                return got
        except (httpx.HTTPError, ValueError, KeyError):
            pass
        time.sleep(5)
    print(f"  timed out after {timeout}s waiting for: {what}")
    return None


# --------------------------------------------------------------------------- checks


def check_exposure() -> None:
    rows = [json.loads(line) for line in compose("ps", "--format", "json").splitlines() if line.strip()]
    published = [
        (r["Service"], p.get("URL"), p.get("PublishedPort"))
        for r in rows
        if r["Service"] in MONITORING
        for p in r.get("Publishers") or []
        if p.get("PublishedPort")
    ]
    exposed = [f"{s}:{port}" for s, url, port in published if url != "127.0.0.1"]
    check("Monitoring ports are bound to 127.0.0.1 only", bool(published) and not exposed,
          ", ".join(f"{s}->{u}:{p}" for s, u, p in published))


def check_scraping() -> None:
    targets = httpx.get(f"{PROM}/api/v1/targets", timeout=10).json()["data"]["activeTargets"]
    health = {t["labels"]["job"]: t["health"] for t in targets}
    check("Prometheus scrapes every target", health and all(h == "up" for h in health.values()),
          ", ".join(f"{j}={h}" for j, h in sorted(health.items())))

    probes = {r["metric"]["probe"]: r["value"][1] for r in promq("sia_probe_success")}
    check("Every synthetic probe succeeds on a healthy system",
          set(probes) >= {"gateway_e2e", "presidio_analyzer", "presidio_anonymizer", "ollama"} and all(v == "1" for v in probes.values()),
          ", ".join(f"{p}={v}" for p, v in sorted(probes.items())))

    rules = httpx.get(f"{PROM}/api/v1/rules", timeout=10).json()["data"]["groups"]
    n = sum(len(g["rules"]) for g in rules)
    firing = [a["alert"] for a in fetch_alerts(AM) if a["severity"] in ("critical", "warning")]
    check("Alert rules are loaded and nothing is firing", n >= 9 and not firing, f"{n} rules; firing: {firing or 'none'}")


def check_privacy() -> None:
    # A request that tries to put personal data into metric labels.
    key = os.environ["PROBER_KEY"]
    httpx.post(
        f"{GATEWAY}/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}", "User-Agent": "jane.doe@example.com-agent"},
        json={"model": "local-small", "max_tokens": 3, "user": "jane.doe@example.com",
              "messages": [{"role": "user", "content": "hi"}]},
        timeout=60,
    )
    time.sleep(20)  # one scrape interval
    series = httpx.get(f"{PROM}/api/v1/series", params={"match[]": '{__name__=~"litellm_.*"}'}, timeout=10).json()["data"]
    text = json.dumps(series)
    bad_labels = sorted({k for s in series for k in s if k in ("client_ip", "user_agent", "user_email", "end_user", "user")})
    check(
        "Metrics hold no personal data (no client IP, user agent, end user, email)",
        bool(series) and not bad_labels and "jane.doe" not in text,
        f"{len(series)} series; personal labels: {bad_labels or 'none'}",
    )


def check_access() -> None:
    scrape = os.environ["PROMETHEUS_SCRAPE_KEY"]
    h = {"Authorization": f"Bearer {scrape}"}
    metrics = httpx.get(f"{GATEWAY}/metrics/", headers=h, timeout=10, follow_redirects=True).status_code
    gen = httpx.post(f"{GATEWAY}/key/generate", headers=h, json={}, timeout=10).status_code
    chat = httpx.post(f"{GATEWAY}/v1/chat/completions", headers=h, timeout=30,
                      json={"model": "local-small", "max_tokens": 1, "messages": [{"role": "user", "content": "x"}]}).status_code
    anon = httpx.get(f"{GATEWAY}/metrics/", timeout=10, follow_redirects=True).status_code
    check(
        "Scrape key reads metrics, cannot create keys or call models; anonymous metrics refused",
        metrics == 200 and gen in (401, 403) and chat in (401, 403) and anon == 401,
        f"metrics={metrics}, key/generate={gen}, chat={chat}, anonymous={anon}",
    )

    anon_g = httpx.get(f"{GRAFANA}/api/dashboards/uid/sia-gateway", timeout=10).status_code
    auth = ("admin", os.environ["GRAFANA_ADMIN_PASSWORD"])
    dash = httpx.get(f"{GRAFANA}/api/dashboards/uid/sia-gateway", auth=auth, timeout=10)
    default = httpx.get(f"{GRAFANA}/api/dashboards/uid/sia-gateway", auth=("admin", "admin"), timeout=10).status_code
    check(
        "Grafana: dashboard provisioned, login required, default password rejected",
        dash.status_code == 200 and anon_g == 401 and default == 401,
        f"panels={len(dash.json().get('dashboard', {}).get('panels', [])) if dash.status_code == 200 else '?'}, "
        f"anonymous={anon_g}, admin/admin={default}",
    )


def check_fault() -> None:
    """Stop the PII analyzer. The gateway's health check keeps saying healthy;
    the probe-based alert must fire anyway, and the agent must find it."""
    print("  stopping presidio-analyzer ...")
    compose("stop", "presidio-analyzer")
    try:
        alert = wait_for(
            "PIIServiceDown",
            lambda: [a for a in fetch_alerts(AM) if a["alert"] == "PIIServiceDown"],
            timeout=240,
        )
        readiness = httpx.get(f"{GATEWAY}/health/readiness", timeout=10)
        claims_healthy = readiness.status_code == 200 and readiness.json().get("status") == "healthy"
        check(
            "Presidio down: probe-based alert fires while the gateway's own health check says healthy",
            bool(alert) and claims_healthy,
            f"alert={'firing' if alert else 'missing'}, /health/readiness={readiness.json().get('status')}",
        )

        # The end-to-end failure is a consequence: Alertmanager inhibits it.
        e2e = wait_for("GatewayEndToEndFailing raised", lambda: any(
            a["labels"]["alertname"] == "GatewayEndToEndFailing"
            for a in httpx.get(f"{AM}/api/v2/alerts", params={"active": "true", "inhibited": "true"}, timeout=10).json()
        ), timeout=150)
        visible = [a["alert"] for a in fetch_alerts(AM)]
        check(
            "Consequential alert is inhibited: the operator sees the cause, not the noise",
            bool(e2e) and "GatewayEndToEndFailing" not in visible and "PIIServiceDown" in visible,
            f"visible: {visible}",
        )

        ex = ToolExecutor(DockerComposeBackend(GATEWAY), audit_path=None, alerts=lambda: fetch_alerts(AM))
        out = unwrap(ex.execute("get_alerts", {}))
        report = degraded_report(ex, "test: model not used")
        check(
            "Agent sees the alert and its runbook (tool and degraded mode)",
            "PIIServiceDown" in out and "presidio-down" in out and "Suggested runbook: presidio-down" in report,
            next((ln.strip() for ln in report.splitlines() if "PIIServiceDown" in ln), "")[:90],
        )
    finally:
        print("  starting presidio-analyzer ...")
        compose("up", "-d", "--wait", "presidio-analyzer")

    resolved = wait_for("alert resolved", lambda: not any(a["alert"] == "PIIServiceDown" for a in fetch_alerts(AM)), timeout=240)
    check("Alert resolves after recovery", resolved is not None)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    check_exposure()
    check_scraping()
    check_privacy()
    check_access()
    if "--fault" in sys.argv[1:]:
        check_fault()
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
