# Gateway returns 5xx errors

## Symptoms
- Clients get HTTP 500, 502 or 503 from `http://127.0.0.1:4000`.

## Checks, in order
1. `check_gateway`: is the gateway reachable, is `db` connected?
2. `list_services`: is any service `exited` or `unhealthy`?
3. `get_logs` on `litellm`: find the first ERROR line, not the last.

## Map the error to the cause
| Log text | Cause | Runbook |
|---|---|---|
| `Presidio PII analysis failed`, `PII check failed` | PII service down | presidio-down |
| `Connection refused` to `host.docker.internal:11434`, `OllamaException` | Model server down | ollama-unreachable |
| `db: Not connected`, `prisma`, `PrismaClient` | Database down | postgres-down |
| `Timeout`, `request_timeout` | Model too slow or GPU busy | ollama-unreachable |

## Do not
- Do not restart the gateway before reading its logs: the restart hides the cause.
