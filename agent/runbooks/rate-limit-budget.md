# A team gets HTTP 429 or 422 (budget)

## Symptoms
- HTTP 429 `Rate limit exceeded ... Limit type: requests`: the key sent more requests per minute than its `rpm_limit`.
- HTTP 422 / 400 `Budget has been exceeded`: the key spent its `max_budget`.

## This is the gateway working as intended
Nothing is broken; no restart is needed.

## Fix
- Find the key alias in the error message or in the gateway logs.
- An admin decides whether to raise the limit: `POST /key/update` with the master key, e.g. `{"key": "...", "rpm_limit": 120}` or a new `max_budget`.
- The agent cannot change limits. Report the finding to the operator.
