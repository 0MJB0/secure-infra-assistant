# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.27", "python-dotenv>=1.0"]
# ///
"""Create the credentials the monitoring stack needs and store them in .env.

    uv run scripts/create_observability_keys.py
    docker compose --profile observability up -d --wait

Each part gets only what it needs:

  PROMETHEUS_SCRAPE_KEY  a key of a read-only admin ("proxy_admin_viewer"): LiteLLM
                         serves /metrics to admins only. Cannot create keys or call
                         models. Not the master key.
  PROBER_KEY             a normal team key: local-small only, 10 requests per
                         minute, $1 per 30 days. The probe is a user like any other.
  GRAFANA_ADMIN_PASSWORD random; Grafana would otherwise start with admin/admin.

Idempotent: values already in .env are kept.
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
load_dotenv(ENV)
BASE = os.environ.get("GATEWAY_URL", "http://127.0.0.1:4000")


def main() -> int:
    admin = {"Authorization": f"Bearer {os.environ['LITELLM_MASTER_KEY']}"}
    http = httpx.Client(base_url=BASE, headers=admin, timeout=30)
    new: list[tuple[str, str, str]] = []

    if not os.environ.get("PROMETHEUS_SCRAPE_KEY"):
        r = http.post("/user/new", json={"user_id": "prometheus-scraper", "user_role": "proxy_admin_viewer"})
        if r.status_code not in (200, 400):  # 400: user exists from an earlier run
            print(f"Could not create the scraper user: HTTP {r.status_code} {r.text[:200]}")
            return 1
        r = http.post(
            "/key/generate",
            json={"user_id": "prometheus-scraper", "key_alias": "prometheus", "models": ["no-default-models"]},
        )
        r.raise_for_status()
        new.append(("PROMETHEUS_SCRAPE_KEY", r.json()["key"], "read-only admin key for /metrics, no model access"))

    if not os.environ.get("PROBER_KEY"):
        r = http.post(
            "/key/generate",
            json={
                "key_alias": "prober",
                "models": ["local-small"],
                "rpm_limit": 10,
                "max_budget": 1,
                "budget_duration": "30d",
                "metadata": {"team": "platform", "purpose": "synthetic monitoring"},
            },
        )
        r.raise_for_status()
        new.append(("PROBER_KEY", r.json()["key"], "synthetic prober: local-small only, 10 rpm, $1 per 30 days"))

    if not os.environ.get("GRAFANA_ADMIN_PASSWORD"):
        new.append(("GRAFANA_ADMIN_PASSWORD", secrets.token_urlsafe(24), "Grafana admin password (user: admin)"))

    if not new:
        print("All monitoring credentials are already in .env; nothing to do.")
        return 0
    with ENV.open("a", encoding="utf-8") as f:
        for name, value, comment in new:
            f.write(f"\n# {comment}\n{name}={value}\n")
    print("Saved to .env: " + ", ".join(n for n, _, _ in new))
    return 0


if __name__ == "__main__":
    sys.exit(main())
