# Database (postgres) down

## Symptoms
- `check_gateway` shows `db` not connected.
- New virtual keys cannot be created; existing keys may fail auth; spend is not recorded.
- Gateway logs mention `prisma`, `PrismaClient`, `connection refused` to `postgres:5432`.

## Checks
1. `list_services`: state and health of `postgres`.
2. `get_logs` on `postgres`: look for `FATAL`, `PANIC`, `No space left on device`, `could not write`.

## Fix
1. Disk full: free disk space first. Restarting does not help.
2. Otherwise restart `postgres` (needs approval), then confirm `check_gateway` shows `db: connected`.

## Do not
- Never delete the `pgdata` volume: it holds all keys and spend history.
