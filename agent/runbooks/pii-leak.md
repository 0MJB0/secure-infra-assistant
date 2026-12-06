# Personal data passed the gateway unmasked (alert PIILeakDetected)

## Symptoms
- Alert `PIILeakDetected`: the synthetic prober sent a chat request containing `probe.user@example.com`, and the address came back in the response.
- Requests still succeed (HTTP 200). Nothing fails visibly, which is why only the probe sees it.

## Why this is serious
Masking is the platform's main promise. If the probe's address leaks, real users' data leaks too, both to the model and back to clients. Treat it as a security incident, not an outage.

## Checks
1. `get_alerts`: is `PIIServiceDown` also firing? If yes, follow runbook presidio-down. Note that a Presidio outage normally rejects requests (fail closed) rather than leaking.
2. `get_logs` on litellm: look for the guardrail at startup (`presidio-pii`), and for config errors.
3. Ask the operator what changed recently. Usual suspects:
   - `litellm/config.yaml` changed. Is the guardrail removed, is `default_on` false, is `mode` changed, is `EMAIL_ADDRESS` missing from `pii_entities_config`?
   - Key or team metadata changed. An admin can switch guardrails off per key.
   - A LiteLLM upgrade changed guardrail behaviour.

## Fix
1. The agent cannot fix configuration: it is read-only, apart from restarts. Escalate to the platform owner.
2. Until masking is confirmed, consider stopping traffic. That is a human decision; the agent must not suggest disabling anything else.
3. Restore the last known-good `litellm/config.yaml` (git) and restart litellm (needs approval).
4. Confirm the alert clears, and run `uv run redteam/pii_redteam.py` and `uv run scripts/smoke_test.py`.
5. Record the window during which data leaked, for the DPIA / incident log.
