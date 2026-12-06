# Secure Infra Assistant

A self-hosted LLM platform that an infrastructure team could actually adopt: local models behind a gateway that enforces authentication, per-team access, rate limits and PII masking, with an agent that helps operators while staying read-only by default.

> **Status:** Phase 1 (secure gateway) is complete and tested. See [Roadmap](#roadmap).

## Architecture

```
 client / agent
      │  Bearer <team virtual key>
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

Each control is checked by `scripts/smoke_test.py` (13 checks, all passing).

| Control | How | Verified by |
|---|---|---|
| No anonymous access | Master key + per-team virtual keys (stored hashed in Postgres) | Request without key → `401` |
| Least privilege | Each key lists the models it may call | Key for `local-chat` calling `local-small` → `403` |
| Rate limits | `rpm_limit` per key | `rpm_limit=1`: second request → `429` |
| Budgets | `max_budget` per key, priced with internal chargeback rates (local models otherwise cost $0, so budgets would never trigger) | Tiny budget: spend is recorded, next request → `422` |
| PII never reaches the model | Presidio guardrail on every request (`default_on`) | Guardrail run on fixed text (no model involved); gateway reports it applied; nothing leaks |
| PII never leaves in a response | Same guardrail on the output (`presidio_filter_scope: both`), streaming included | Prompt holds no email, model builds one → client gets `<EMAIL_ADDRESS>` |
| Callers cannot opt out | Opt-out is read only from admin-set key/team metadata, never from the request body | Request with `disable_global_guardrails` in its metadata is still masked |
| Fails closed | Explicit PII entity list makes analyzer errors reject the request; gateway waits for Presidio at startup | `--fail-closed`: analyzer stopped → `500`, nothing forwarded |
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
uv run scripts/smoke_test.py                # 12 checks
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

## Roadmap

- [x] **Phase 1: Secure gateway.** Local models, virtual keys, model-level access control, rate limits and budgets, input and output PII masking that fails closed, pinned images, automated checks.
- [ ] **Phase 2: Infra agent.** A tool-using agent for on-call work: read pod logs, summarise alerts, suggest runbook steps. Read-only tools by default; any write action needs explicit human approval.
- [ ] **Phase 3: Kubernetes.** Run the stack on a local k3d cluster with manifests and a Helm chart. The agent gets a read-only `ServiceAccount` (RBAC).
- [ ] **Phase 4: Red teaming and governance.** Prompt-injection and jailbreak tests with promptfoo or garak in CI. OWASP LLM Top 10 mapping. EU AI Act risk classification and a short DPIA.
- [ ] **Phase 5: Observability.** Langfuse traces for latency, token use and guardrail hits per team.

## Hardware notes

Built and tested on a laptop RTX 3050 (4 GB VRAM, 16 GB RAM). `qwen3:4b-instruct` runs at about 2/3 GPU and 1/3 CPU. The default `qwen3:4b` tag always reasons before it answers, which is too slow for interactive use on this GPU, so the gateway serves the instruct variant.

## Known limitations

- **Ollama itself has no authentication.** Anything on this host can call `127.0.0.1:11434` directly and skip the gateway. That is acceptable on a single-user machine. Phase 3 moves the model server into the cluster behind a `NetworkPolicy` so that only the gateway can reach it.
- Budgets are checked before each request, so the request that crosses the budget still completes. Spend is written to Postgres in batches, a few seconds late.
- PII masking covers chat completions only. The Presidio hook reads `messages`, so embedding requests (`local-embed`, text in `input`) pass through unmasked, even though the gateway still lists the guardrail in its `x-litellm-applied-guardrails` header. This must be fixed before Phase 2 adds retrieval. One option is to mask documents before they are embedded.

- Presidio is configured for English. Estonian personal codes (*isikukood*) and other Estonian identifiers need a custom recognizer.
- Masking is pattern- and NER-based: it reduces risk, it does not guarantee that no personal data gets through.
- Single-node setup. No TLS between services, because everything runs on one host's loopback network.
