# PII service down (presidio-analyzer / presidio-anonymizer)

## Symptoms
- Every chat and embedding request fails with HTTP 500.
- Gateway logs: `Presidio PII analysis failed`, `Presidio PII anonymization failed`, `ClientConnectorDNSError`, `ClientConnectorError`, `embedding-pii: PII check failed`.
- `presidio-analyzer` or `presidio-anonymizer` is `exited`, `restarting` or `unhealthy`.

- The gateway health endpoint can still say `healthy`: it does not check the PII services.

## Why this is expected
The gateway fails closed: when it cannot check a prompt for personal data, it rejects the request instead of sending it unmasked. Do NOT disable the guardrail to restore service.

## Checks
1. `list_services`: state and health of both Presidio services.
2. `get_logs` on the failed Presidio service: look for out-of-memory, `Killed`, or model-loading errors.

## Fix
1. Restart the failed Presidio service (needs approval).
2. Wait until it reports `healthy` (about 20 s, spaCy model loads at startup).
3. Retry one request. If it crashes again with out-of-memory, raise Docker Desktop's memory limit.
