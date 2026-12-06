# Data protection impact assessment (short form)

GDPR Art. 35. Prepared as a precaution: the processing uses a new technology (LLMs) and may involve employees' and customers' data in free text, two of the criteria in the EDPB's DPIA guidelines (WP248). A full DPIA needs the controller's DPO and the actual use cases of the teams on the platform. This document covers the platform itself.

## 1. Processing

| | |
|---|---|
| Controller | The organisation operating the platform. |
| Purpose | Give internal teams access to language models without sending data to third parties. Operate and troubleshoot the platform (the infra agent). |
| Data subjects | Employees who use the platform. Customers and other people whose data appears in prompts or in the logs the agent reads. |
| Personal data | (a) Prompt and response text: may contain anything, including names, contact data, national IDs and, by accident, special categories. (b) Request metadata: virtual key, team, model, time, token counts, cost, client IP, user agent, error messages. (c) Service logs read by the agent. (d) The agent's audit log: tool names, arguments and hashes, no log contents. |
| Recipients | None outside the organisation. Models run on the organisation's own hardware (Ollama). No third-country transfer. |
| Storage | Prompt and response text is **not stored**. Checked: 0 of 175 spend-log rows contained message or response bodies, and test identifiers were absent from the database and the gateway's logs. Metadata (b) is kept in Postgres. Service logs (c) follow Docker or Kubernetes log rotation. The audit log (d) stays on the operator's machine. |

## 2. Necessity and proportionality

- **Lawful basis.** Legitimate interest (Art. 6(1)(f)): secure internal use of AI tools, and platform operation and security. Employee data falls under employment law as well (Art. 88). Each team's own use case needs its own basis.
- **Data minimisation.**
  - Personal data is masked before it reaches the model, in both directions, including embeddings.
  - Prompts are not stored.
  - The agent's audit log holds metadata only.
  - IP addresses, dates and URLs are left visible on purpose: incident work needs them, and they never leave the host.
- **Purpose limitation.** Usage and spend metadata are for budgets and capacity only. **They must not be used to evaluate employees' performance.** That would be a new purpose, need its own assessment, and could bring the system under the AI Act's Annex III, point 4.
- **Storage limitation.** Define a retention period for `LiteLLM_SpendLogs`; 90 days is suggested. This is **not yet implemented**.

## 3. Risks and measures

| Risk | Likelihood before / after | Severity | Measures | Residual |
|---|---|---|---|---|
| Personal data in prompts processed by the model | High / low | Medium | Presidio masking of input and output. Custom recognizers for secrets, EE/TR national IDs and obfuscated email. Fail closed. No opt-out for clients. | Masking is pattern- and NER-based. Known gaps (spaced or encoded identifiers, non-English names, local phone numbers) are listed in the red-team report and tested in CI. |
| Special-category data (health, beliefs and similar, Art. 9) in prompts | Low / low | High | User guidance: do not enter it. Nothing is stored. Processing stays local. | **Not detected by the guardrail.** Teams handling such data need their own assessment. |
| Data leaves the organisation | Low / very low | High | Local models. Kubernetes NetworkPolicy blocks internet egress from the gateway and Presidio (tested). | Ollama has no authentication on the host. Acceptable for a single user; on a shared host, move it into the cluster. |
| Credentials or secrets in prompts and logs | Medium / low | High | SECRET recognizer (key=value assignments, sk-, AKIA, ghp_, bearer, JWT, private keys). | Free-form secrets with no recognisable shape. |
| Agent misuse or prompt injection causes an unwanted action | Medium / low | Medium | Human approval with an injection warning. Allowlist. RBAC in Kubernetes. Audit log. | An inattentive approver. |
| Employee monitoring through usage data | Low / low | Medium | Purpose limitation (above). Access to the database is limited to admins. Prometheus drops client IP, user agent, end-user and e-mail labels before storing metrics, so dashboards show teams and keys, not people. Metrics are kept for 15 days. | Organisational control only. |
| Unauthorised access to metadata | Low / low | Medium | Postgres reachable only from the gateway (NetworkPolicy, tested). Secrets from `.env`, not in the chart. | Kubernetes Secrets are not encrypted at rest in this k3s setup. |

## 4. Data subject rights

- **Access and erasure.** Prompts are not stored, so requests concern the metadata only (b). That metadata is linked to a virtual key, not directly to a person: map keys to people through the key's team and alias, and delete rows by key.
- **Logs.** Service logs rotate. The agent's audit log contains no log contents.

## 5. Actions before production use

1. Set and enforce a retention period for spend logs.
2. Write user guidance: what may be entered, and the known masking gaps.
3. Have the DPO review this assessment and the teams' use cases.
4. Encrypt Kubernetes Secrets at rest (k3s `--secrets-encryption`), or use an external secret store.
5. Put Ollama behind the cluster's network policy (in-cluster model server).
