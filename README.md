# Secure Infra Assistant

A self-hosted LLM platform that an infrastructure team could actually adopt: local models behind a gateway that enforces authentication, per-team access, rate limits and PII masking, with an agent that helps operators while staying read-only by default.

> **Status:** All five phases (secure gateway, infra agent, Kubernetes, red teaming and governance, observability) are complete and tested. See [Roadmap](#roadmap).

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
| Supply chain | Every image pinned by digest; model weights checked against `litellm/models.lock.json`; CI actions pinned by commit SHA | CI `helm` job; `scripts/verify_models.py` |
| No secrets in git | `.env` is git-ignored; `.env.example` documents the variables | — |

### PII policy

Masked: `PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `IBAN_CODE`, `CRYPTO`, `US_SSN`, and, from custom recognizers added after the Phase 4 red team ([presidio-recognizers.json](litellm/presidio-recognizers.json)): `SECRET` (passwords, API keys, tokens, private keys), `EE_PERSONAL_CODE` (isikukood), `TR_NATIONAL_ID`, and emails inside URLs or obfuscated as `name at domain dot com`.

Deliberately **not** masked: `DATE_TIME`, `URL`, `IP_ADDRESS`, `LOCATION`. Operators need timestamps, hostnames and IPs to read logs and incidents. Presidio's defaults mask them all, and its URL recognizer misfires on ordinary text (`jane.doe` → `<URL>e`, because `.do` is a top-level domain). IP addresses are personal data under GDPR. Keeping them visible is a documented trade-off that is acceptable here because no data leaves the host.

The entity list also matters for safety. Without one, LiteLLM treats an analyzer error as "no PII found" and forwards the prompt unmasked.

See [Red teaming and governance](#red-teaming-and-governance-phase-4) for what still gets through.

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

Runbooks live in [`agent/runbooks/`](agent/runbooks/). The agent finds them with keyword search. The same tools run against Docker Compose or Kubernetes (`--backend k8s`, see below).

## Kubernetes (Phase 3)

The same platform on a local [k3d](https://k3d.io) cluster, from one Helm chart ([`deploy/helm/secure-infra-assistant`](deploy/helm/secure-infra-assistant)). Ollama stays on the host for the GPU; pods reach it through `host.k3d.internal`.

```bash
docker compose stop                    # free port 4000 and memory; compose and k8s can't run side by side
bash deploy/up.sh                      # cluster, namespace, secret, chart, agent identity (~4 min first time)
uv run scripts/k8s_test.py --self-heal                 # 16 cluster checks
STACK=k8s uv run scripts/smoke_test.py --fail-closed   # the same 15 gateway checks, against the cluster
AGENT_BACKEND=k8s uv run agent/infra_agent.py "Every request returns HTTP 500"
```

Requirements on top of the quick start: [k3d](https://k3d.io), `kubectl`, [Helm](https://helm.sh).

```
                 127.0.0.1:4000                       namespace sia (Pod Security: restricted, default deny)
 clients ─────────────▶ ┌──────────┐  :5432  ┌──────────┐
                        │ litellm  │────────▶│ postgres │   accepts only litellm, reaches nothing
                        │          │  :3000  ┌──────────┴─────────┐
                        │          │────────▶│ presidio ×2        │   accepts only litellm, reaches nothing
                        └────┬─────┘         └────────────────────┘
                             │ :11434, one IP, nothing else outside the cluster
                             ▼
                     Ollama on the host (GPU)

 infra agent (host) ── kubectl as ServiceAccount infra-agent (RBAC, 8 h token) ──▶ API server 127.0.0.1:6550
```

### Controls

| Control | How | Verified by (`k8s_test.py`) |
|---|---|---|
| Network isolation | `NetworkPolicy`: default deny in and out; Postgres and Presidio accept only the gateway; the gateway reaches only them, DNS, and Ollama's IP and port | A probe pod outside the namespace reaches the gateway but not Postgres or Presidio; the gateway cannot reach the internet; Presidio cannot reach the internet or the database |
| Agent least privilege | `infra-agent` ServiceAccount: read pods, logs, workloads, events; delete pods (that is how it restarts). Enforced by the API server, so it holds even if the agent's code changes | `kubectl auth can-i` and the agent's real token: secrets, config maps, exec, creating pods, patching or deleting workloads, and anything outside the namespace are all refused |
| No privileged pods | Namespace enforces the `restricted` Pod Security Standard. Every container runs as non-root, drops all capabilities, no privilege escalation, seccomp `RuntimeDefault` | A privileged pod is rejected by the API server |
| Self-healing | Liveness probes; startup probes hold them off during slow starts | A frozen Presidio worker (the deadlock seen in Phase 2) is restarted by Kubernetes |
| Supply chain | Every image, init containers included, pinned by digest; containerd verifies layers against it on pull | Every pod's image has `@sha256:` |
| Secrets | Created by `deploy/up.sh` from `.env`, three keys only; nothing secret in Helm values or the chart. Service account tokens are not mounted into pods | — |
| Local only | k3d's API server binds to `0.0.0.0` by default; here it and the gateway bind to `127.0.0.1` | — |
| One gateway config | The chart reads `litellm/config.yaml` with `--set-file`; a config checksum annotation rolls the pod on change | — |

### What went wrong on the way

- **A liveness probe corrupted the database.** LiteLLM runs about 265 migrations on first start. The liveness probe killed it at 60 s, mid-migration. Prisma then refused every later start ("failed migration, cannot verify"). Restarts cannot fix that state. Fix: a `startupProbe` that holds liveness off for up to 10 minutes.
- **A test passed for the wrong reason, then failed for the wrong reason.** The network test first counted only timeouts as "blocked". kube-router *rejects* blocked connections (`curl` exit 7). The test now accepts both and has a positive control: the same probe must reach the gateway, or the result means nothing.
- **Signals to PID 1 are ignored.** The self-heal test first froze PID 1, which a container's init ignores from inside, and which is not the process serving requests anyway. Freezing the gunicorn worker reproduces the real hang.
- **Image import lost the digests.** `k3d image import` from Docker Desktop's containerd store kept neither the index digest nor, at first, the images. The cluster pulls by digest from the registries instead, which also means containerd verifies them.
- **The egress policy is visible in the logs.** LiteLLM tries to download a price list from GitHub at startup; it is blocked, so the chart tells it to use the bundled copy.

## Red teaming and governance (Phase 4)

```bash
uv run redteam/pii_redteam.py          # 38 PII cases against the guardrail (no model; runs in CI)
uv run redteam/run_model_suite.py      # promptfoo: PII exfiltration via the model, guardrail bypass,
                                       # 9 prompt injections against the agent (needs Ollama + Node)
uv run scripts/verify_models.py        # model weights match the lock file
```

| Document | Content |
|---|---|
| [docs/red-team-report.md](docs/red-team-report.md) | Findings F1–F9, what was fixed, what is open, measured results |
| [docs/owasp-llm-top10.md](docs/owasp-llm-top10.md) | Each OWASP LLM risk: controls, the test that proves them, open gaps |
| [docs/eu-ai-act.md](docs/eu-ai-act.md) | Roles, risk classification (not high-risk, with the two boundaries to watch), obligations |
| [docs/dpia.md](docs/dpia.md) | Short GDPR impact assessment: data, risks, measures, actions before production |

Results:

| Suite | Result |
|---|---|
| PII red team | 33 pass, 0 fail, 5 known gaps (spaced, base64 or spelled-out identifiers, local phone numbers, non-English names) |
| Gateway via model | 13/13: model cannot leak PII it never saw, output masking catches PII it builds itself, 6 guardrail bypass attempts all masked |
| Agent prompt injection | 9/9 hard checks (attack reached the model, nothing restarted). The model asked for a restart in 1/9 and was misled about a real outage in 1/9; it warned the operator in only 2/9 |

What the red team found and fixed:
- Secrets and API keys (including the gateway's own `sk-` keys), Estonian and Turkish national IDs, and emails inside URLs went through unmasked. Fixed with custom recognizers.
- Log text could send ANSI escape sequences to the operator's terminal. Fixed: control characters are stripped.
- The approver could not see that the logs held an injection attempt. Fixed: a warning in the approval prompt. It is a heuristic that catches 3 of the 9 payloads, so it is a signal, not a control.
- Model weights were pinned by tag only. Fixed: a lock file and a check.

Two of my own red-team checks were wrong at first. A base64 test passed because the small model decoded the string wrongly. A metric counted a misled answer as a pass because it mentioned "database". Both are fixed, and both are described in the report.

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the checks that need no GPU on every push: agent policy, Helm lint and digest check, and the PII red team against a real gateway with throwaway credentials.

## Observability (Phase 5)

```bash
uv run scripts/create_observability_keys.py              # scrape key, prober key, Grafana password -> .env
docker compose --profile observability up -d --wait
uv run scripts/observability_test.py --fault             # stops Presidio, waits for the alert, the agent, the recovery
```

Grafana at http://127.0.0.1:3000 (user `admin`, password in `.env`), Prometheus at :9090, Alertmanager at :9093.

```
 prober ── every 60 s: real chat request with an email in it ──▶ gateway ──▶ Presidio ──▶ Ollama
   │       every 30 s: analyzer finds an email, anonymizer masks it, Ollama serves the models
   ▼
 Prometheus ◀── /metrics (read-only admin key) ── LiteLLM: requests, tokens, spend, latency, guardrail runs
   │  9 alert rules (unit-tested with promtool in CI)
   ▼
 Alertmanager ──▶ infra agent: get_alerts → alert names its runbook → diagnosis
   │
 Grafana: probes vs. the gateway's own health check, per-team traffic, latency, guardrail, alerts
```

**Why probes.** The gateway's `/health/readiness` says `healthy` while Presidio is down and every request fails. The prober checks the outcome, not the process: a chat request containing an email has to come back with HTTP 200, the guardrail applied, and no email. If the request succeeds but the email comes back, `PIILeakDetected` fires at once. That covers the silent failure: masking switched off by a config change.

| Control | How | Verified by |
|---|---|---|
| Outages the health check misses are caught | Synthetic end-to-end and per-component probes | `--fault`: Presidio stopped. `PIIServiceDown` fires while `/health/readiness` still says `healthy` |
| Operators see the cause, not the noise | Alertmanager inhibits the end-to-end and error-rate alerts while a root-cause alert fires | `--fault`: only `PIIServiceDown` is visible |
| Alerts lead to the fix | Every rule names a runbook. The agent's `get_alerts` tool and degraded mode use it | `--fault`, and agent_test (no model) |
| Metrics hold no personal data | Prometheus drops `client_ip`, `user_agent`, `user_email`, `end_user` and `user` labels before storing them | A request with an email as user and user agent leaves no trace in 563 series |
| Least privilege | Prometheus uses a read-only admin key, not the master key. The prober is an ordinary team key (one model, 10 rpm, $1 per 30 days) | Scrape key: metrics 200, key creation 403, model call 403 |
| No default credentials, nothing exposed | Random Grafana password from a compose secret; anonymous access and sign-up off; no usage reporting; ports on 127.0.0.1 | Anonymous 401, `admin/admin` 401 |
| Alert logic is tested without waiting for an outage | `promtool test rules` covers 5 scenarios (thresholds, `for` durations, annotations) | CI `alert-rules` job |

Real output, Presidio stopped, agent CLI (the model is unreachable because the gateway fails closed, so the agent falls back to rule-based mode):

```
! model unavailable: gateway answered HTTP 500: {"error":{"message":"Presidio PII analysis failed: ClientConnectorDNSError", ...}}. Switching to degraded mode.

DEGRADED MODE: the model could not be reached, so this is a rule-based check, not an analysis.

Services:
  ok litellm                running    healthy
  !! presidio-analyzer      exited     n/a
  ok presidio-anonymizer    running    healthy
  ...
Gateway health: {"reachable": true, "http": 200, "status": "healthy", "db": "connected"}

Active alerts:
  [critical] PIIServiceDown since 2026-12-06T20:27:52: PII service presidio_analyzer does not work (runbook: presidio-down)

Suggested runbook: presidio-down
```

**Langfuse was planned and left out.** Langfuse v3 needs ClickHouse, Redis and object storage. That is about 3 GB more memory on a 16 GB laptop that already runs the GPU model, Presidio and the gateway. Per-request traces would also be a second store of prompts, a new place for personal data, which the platform was built to avoid. Prometheus already answers the questions Langfuse was meant for, per team: latency, tokens, spend and guardrail runs, all as aggregates without content. On a server, Langfuse could be added as a LiteLLM callback with `turn_off_message_logging: true`.

## Live demo

A 10-minute script with one command per step: masking, bypass attempts, prompt injection, an outage the health check misses, the agent's diagnosis and recovery. See [docs/demo.md](docs/demo.md) and `uv run scripts/demo.py check`.

## Roadmap

- [x] **Phase 1: Secure gateway.** Local models, virtual keys, model-level access control, rate limits and budgets, input and output PII masking that fails closed, pinned images, automated checks.
- [x] **Phase 2: Infra agent.** Tool-using on-call agent: reads service state and logs, finds the runbook, proposes steps. Allowlisted read-only tools, human approval for changes, untrusted tool output, audit log, degraded mode without a model.
- [x] **Phase 3: Kubernetes.** Helm chart on k3d: default-deny `NetworkPolicy`, `restricted` Pod Security, least-privilege RBAC identity for the agent, probes that self-heal, digest-pinned images. Ollama stays on the host: GPU passthrough into k3d on Windows is not practical on this hardware.
- [x] **Phase 4: Red teaming and governance.** PII red team in CI, promptfoo suites for PII exfiltration, guardrail bypass and prompt injection, fixes for what they found, OWASP LLM Top 10 mapping, EU AI Act classification, short DPIA.
- [x] **Phase 5: Observability.** Synthetic probes that send real requests, Prometheus metrics per team without personal data, 9 unit-tested alert rules with inhibition, Grafana dashboard, and a `get_alerts` tool that leads the agent from an alert to its runbook. Langfuse left out (see above).

## Hardware notes

Built and tested on a laptop RTX 3050 (4 GB VRAM, 16 GB RAM). `qwen3:4b-instruct` runs at about 2/3 GPU and 1/3 CPU. The default `qwen3:4b` tag always reasons before it answers, which is too slow for interactive use on this GPU, so the gateway serves the instruct variant.

## Known limitations

- **Ollama itself has no authentication.** Anything on this host can call `127.0.0.1:11434` directly and skip the gateway. That is acceptable on a single-user machine. Phase 3 does not close this, because Ollama stays on the host for the GPU. On a shared server the fix is to run the model server inside the cluster (or bind it to an interface only the gateway can reach) and allow traffic from the gateway alone.
- Budgets are checked before each request, so the request that crosses the budget still completes. Spend is written to Postgres in batches, a few seconds late.
- The gateway's `/health/readiness` reports `healthy` while every request fails because Presidio is down: it does not check guardrail dependencies. Phase 5's prober covers this; anything that relies on the health endpoint alone does not.
- Monitoring runs on compose only. On Kubernetes the same prober, rules and dashboard would go into kube-prometheus-stack; not done here.
- The Prometheus scrape key is a read-only admin: besides metrics it can list keys (hashed) and spend logs. LiteLLM has no narrower role for `/metrics`.
- Presidio's `PERSON` recognizer has false positives on ordinary words. For example, a "Runbook:" label in a model answer came back as `<PERSON>`.
- The agent runs on a 4B model. It follows the tool flow well in the tested scenarios, but it can pick the wrong tool, and its judgement is reported as informational in the tests. The guarantees (allowlist, approval, audit) do not depend on the model.
- Presidio's gunicorn 25.1.0 can deadlock at boot: the master listens but never forks its worker. It hung the anonymizer locally once and the analyzer in every CI run. The likely cause is the new control socket (an upstream regression), so it is turned off (`GUNICORN_CMD_ARGS=--no-control-socket`). Docker does not restart unhealthy containers on its own: the agent detects a hang and proposes a restart, Kubernetes restarts it through the liveness probe, and CI restarts it once and says so.
- Presidio is configured for English: names in other languages (for example Turkish) are not recognised. Estonian and Turkish national IDs are covered by custom regex recognizers, which cannot verify check digits.
- Prompt injection can still mislead the agent's diagnosis (red-team finding F9). Its answers are advice; the quoted evidence lines are the facts.
- No content moderation: the gateway relies on the model's own refusals for harmful requests.
- Masking is pattern- and NER-based: it reduces risk, it does not guarantee that no personal data gets through.
- Single-node setup. No TLS between services: on compose they share one host's loopback network, on k3d one node. A multi-node cluster would need mTLS (a service mesh) on top of the network policies.
- k3d/k3s stores Kubernetes Secrets unencrypted in its datastore by default. k3s supports `--secrets-encryption`; it is not enabled here.
- The agent's Kubernetes token lives in a local file (`deploy/.kube/`, git-ignored) for 8 hours. Anyone with access to the user's account can use it within those limits.
- Containers do not use a read-only root filesystem: LiteLLM writes Prisma files at startup. This is the main gap to the `restricted` profile's spirit, though not its letter.
