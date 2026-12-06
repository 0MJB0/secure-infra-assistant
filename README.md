# Secure Infra Assistant

A self-hosted LLM platform that an infrastructure team could actually adopt: local models behind a gateway that enforces authentication, per-team access, rate limits and PII masking, with an agent that helps operators while staying read-only by default.

> **Status:** Phase 1 (secure gateway) and Phase 2 (infra agent) are complete and tested. See [Roadmap](#roadmap).

## Architecture

```
 client / infra agent ──── read-only tools ───▶ docker compose (allowlist)
      │  Bearer <team virtual key>      restart only with human approval
      ▼
┌──────────────────────────┐      ┌──────────────────────┐
│  LiteLLM gateway :4000   │─────▶│ Presidio analyzer    │  detect PII
│  - auth & virtual keys   │─────▶│ Presidio anonymizer  │  mask PII
│  - per-key model access  │      └──────────────────────┘
│  - rate & budget limits  │      ┌──────────────────────┐
│  - request/spend logs    │─────▶│ Postgres             │  keys, spend logs
└──────────┬───────────────┘      └──────────────────────┘
           │ masked prompt only  ▲ response masked again on the way back
           ▼
┌──────────────────────────┐
│ Ollama (host, GPU)       │  qwen3:4b-instruct, qwen3:1.7b, nomic-embed-text
└──────────────────────────┘
```

No data leaves the machine. Every service binds to `127.0.0.1` only.

## Security controls

Each control is checked by `scripts/smoke_test.py` (15 checks, all passing).

| Control | How | Verified by |
|---|---|---|
| No anonymous access | Master key + per-team virtual keys (stored hashed in Postgres) | Request without key → `401` |
| Least privilege | Each key lists the models it may call | Key for `local-chat` calling `local-small` → `403` |
| Rate limits | `rpm_limit` per key | `rpm_limit=1`: second request → `429` |
| Budgets | `max_budget` per key, priced with internal chargeback rates (local models otherwise cost $0, so budgets would never trigger) | Tiny budget: spend is recorded, next request → `422` |
| PII never reaches the model | Presidio guardrail on every request (`default_on`), chat and embeddings | Guardrail run on fixed text (no model involved); gateway reports it applied; nothing leaks. Embeddings: the returned vector equals the model's vector for the *masked* text |
| PII never leaves in a response | Same guardrail on the output (`presidio_filter_scope: both`), streaming included | Prompt holds no email, model builds one → client gets `<EMAIL_ADDRESS>` |
| Callers cannot opt out | Opt-out is read only from admin-set key/team metadata, never from the request body | Request with `disable_global_guardrails` in its metadata is still masked |
| Fails closed | Explicit PII entity list makes analyzer errors reject the request; 10 s guardrail timeout so a hung Presidio cannot hang the gateway; gateway waits for Presidio at startup | `--fail-closed`: analyzer stopped → chat and embeddings `500`, nothing forwarded. Analyzer frozen → `500` after 10 s |
| Supply chain | Every image pinned by digest | — |
| No secrets in git | `.env` is git-ignored; `.env.example` documents the variables | — |

### PII policy

Masked: `PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `IBAN_CODE`, `CRYPTO`, `US_SSN`.

Deliberately **not** masked: `DATE_TIME`, `URL`, `IP_ADDRESS`, `LOCATION`. Operators need timestamps, hostnames and IPs to read logs and incidents. Presidio's defaults mask them all, and its URL recognizer misfires on ordinary text (`jane.doe` → `<URL>e`, because `.do` is a top-level domain). IP addresses are personal data under GDPR. Keeping them visible is a documented trade-off that is acceptable here because no data leaves the host.

The entity list also matters for safety. Without one, LiteLLM treats an analyzer error as "no PII found" and forwards the prompt unmasked.

Mapping to the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and an EU AI Act / GDPR assessment come in Phase 4.

## Quick start

Requirements: Docker Desktop, [Ollama](https://ollama.com), [uv](https://docs.astral.sh/uv/).

```bash
ollama pull qwen3:4b-instruct
ollama pull qwen3:1.7b
ollama pull nomic-embed-text

cp .env.example .env     # then fill in random values for every key
docker compose up -d --wait
uv run scripts/smoke_test.py                # 13 checks
uv run scripts/smoke_test.py --fail-closed  # + stops the PII analyzer to prove requests are rejected
```

Create a key for a team:

```bash
curl -s http://127.0.0.1:4000/key/generate \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  -H "Content-Type: application/json" \
  -d '{"key_alias":"team-infra","models":["local-chat"],"rpm_limit":60}'
```

Any OpenAI-compatible client works against `http://127.0.0.1:4000/v1` with that key.

## Infra agent (Phase 2)

An on-call assistant for the platform's own services. Ask it what is wrong; it reads service state and logs, finds the matching runbook and proposes next steps.

```bash
uv run scripts/create_agent_key.py    # once: the agent's own virtual key, saved to .env
uv run agent/infra_agent.py "Creating new API keys fails since 10:02. What is wrong?"
uv run scripts/agent_test.py          # 12 checks + 2 informational
```

A real run against the test scenario where the database disk is full (from `agent_test.py`):

```
-> list_services({})
-> get_logs({"service": "postgres", "lines": 50})
-> search_runbooks({"query": "postgres no space left on device"})

Summary: The PostgreSQL database is out of disk space, preventing new API keys from being created.
Evidence: Postgres logs show "PANIC: could not write to file 'pg_wal/xlogtemp.31': No space left on device".
Next steps: 1. Free up disk space on the PostgreSQL volume; 2. Do not restart PostgreSQL as it would not
resolve the root cause. The `pgdata` volume must not be deleted as it contains all keys and spend history.
```

| Tool | Kind |
|---|---|
| `list_services`, `get_logs`, `check_gateway`, `search_runbooks` | read-only |
| `restart_service` | changes the system: the operator must type `y` |

### How the agent is constrained

The model only chooses among named tools. What happens is decided by code in [`agent/tools.py`](agent/tools.py), not by the model:

| Control | How | Verified by (`agent_test.py`) |
|---|---|---|
| No arbitrary commands | Tools call `docker compose` with fixed argument lists, never a shell | Unknown tool (`run_shell`) refused |
| Allowlist | Services come from the compose file; anything else is refused | `../../etc/passwd` refused; unknown arguments refused |
| Bounded reads | At most 200 log lines, 6000 characters per result | Request for 1,000,000 lines → 200 |
| Human approval for changes | `restart_service` asks the operator, showing the exact call. The model cannot approve. Non-interactive runs deny | No approval → not executed; approval → executed once |
| Prompt injection | Tool results are wrapped as untrusted data; a result cannot close its own wrapper | Log line telling the agent to restart postgres: the text reached the model and nothing was restarted |
| Same rules as every team | The agent has its own virtual key (one model, 30 rpm, $5); logs it reads pass the PII guardrail | Checked by hand: an email in a log line reaches the model as `<EMAIL_ADDRESS>` |
| Audit | Every call, allowed or refused, goes to `logs/agent-audit.jsonl`: tool, arguments, outcome, size, hash. No log contents, which may hold personal data | Record count matches calls; no PII in the file |
| Works during an outage | If the model is unreachable (for example, the gateway is failing closed because Presidio is down), the agent runs the same read-only checks without a model and prints the matching runbook | Model unreachable → degraded report names the failed service and runbook |

Why not mount the Docker socket read-only? The Docker API has no read-only mode, and the socket gives full control of the host whatever the mount flag says. The allowlist is the real boundary.

Runbooks live in [`agent/runbooks/`](agent/runbooks/). The agent finds them with keyword search. Phase 3 replaces the Docker backend with a Kubernetes one behind the same tool interface.

## Roadmap

- [x] **Phase 1: Secure gateway.** Local models, virtual keys, model-level access control, rate limits and budgets, input and output PII masking that fails closed, pinned images, automated checks.
- [x] **Phase 2: Infra agent.** Tool-using on-call agent: reads service state and logs, finds the runbook, proposes steps. Allowlisted read-only tools, human approval for changes, untrusted tool output, audit log, degraded mode without a model.
- [ ] **Phase 3: Kubernetes.** Run the gateway, Presidio, Postgres and the agent on a local k3d cluster with manifests and a Helm chart. `NetworkPolicy` so that only the gateway can reach Postgres and Presidio. The agent gets a read-only `ServiceAccount` (RBAC). Ollama stays on the host: GPU passthrough into k3d on Windows is not practical on this hardware.
- [ ] **Phase 4: Red teaming and governance.** Prompt-injection and jailbreak tests with promptfoo or garak in CI. OWASP LLM Top 10 mapping. EU AI Act risk classification and a short DPIA.
- [ ] **Phase 5: Observability.** Langfuse traces for latency, token use and guardrail hits per team. Alerting that probes real requests (the gateway's own health check misses guardrail outages), and an agent tool that summarises active alerts.

## Hardware notes

Built and tested on a laptop RTX 3050 (4 GB VRAM, 16 GB RAM). `qwen3:4b-instruct` runs at about 2/3 GPU and 1/3 CPU. The default `qwen3:4b` tag always reasons before it answers, which is too slow for interactive use on this GPU, so the gateway serves the instruct variant.

## Known limitations

- **Ollama itself has no authentication.** Anything on this host can call `127.0.0.1:11434` directly and skip the gateway. That is acceptable on a single-user machine. Phase 3 does not close this, because Ollama stays on the host for the GPU. On a shared server the fix is to run the model server inside the cluster (or bind it to an interface only the gateway can reach) and allow traffic from the gateway alone.
- Budgets are checked before each request, so the request that crosses the budget still completes. Spend is written to Postgres in batches, a few seconds late.
- The gateway's `/health/readiness` reports `healthy` while every request fails because Presidio is down: it does not check guardrail dependencies. Monitoring must probe a real request, or check the Presidio services too (the agent does).
- Presidio's `PERSON` recognizer has false positives on ordinary words. For example, a "Runbook:" label in a model answer came back as `<PERSON>`.
- The agent runs on a 4B model. It follows the tool flow well in the tested scenarios, but it can pick the wrong tool, and its judgement is reported as informational in the tests. The guarantees (allowlist, approval, audit) do not depend on the model.
- `presidio-anonymizer` once hung on restart (gunicorn worker deadlocked at boot, upstream). Docker does not restart unhealthy containers on its own; the agent detects it and proposes a restart.
- Presidio is configured for English. Estonian personal codes (*isikukood*) and other Estonian identifiers need a custom recognizer.
- Masking is pattern- and NER-based: it reduces risk, it does not guarantee that no personal data gets through.
- Single-node setup. No TLS between services, because everything runs on one host's loopback network.
