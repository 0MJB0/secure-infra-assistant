"""Tools the infra agent may use, and the policy that guards them.

The model never runs commands. It can only ask for one of the tools below by
name. Every request goes through `ToolExecutor`, which:

  - rejects tools and services that are not on the allowlist,
  - clamps arguments (a model cannot ask for a million log lines),
  - asks a human before any tool that changes something (`writes=True`);
    the model has no way to grant that approval,
  - wraps every tool result as untrusted data, so text inside a log line
    cannot pose as an instruction,
  - writes an audit record for every call, allowed or not. The audit log holds
    metadata only (tool, arguments, outcome, size), never log contents, which
    may contain personal data.

Two backends, same tools:

- Docker Compose: `docker compose` with fixed argument lists, never a shell.
  A read-only Docker socket would not help: the Docker API has no read-only
  mode. Here the allowlist in this file is the only boundary.
- Kubernetes: `kubectl` as the `infra-agent` ServiceAccount. The API server
  enforces its RBAC role (read pods, logs, workloads; delete pods; nothing
  else), so the boundary holds even if this file is changed.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

ROOT = Path(__file__).resolve().parent.parent
RUNBOOKS = Path(__file__).resolve().parent / "runbooks"

MAX_LOG_LINES = 200
DEFAULT_LOG_LINES = 50
MAX_OUTPUT_CHARS = 6000


# --------------------------------------------------------------------------- backends


class Backend(Protocol):
    """What the tools need from the infrastructure."""

    def services(self) -> list[str]: ...
    def status(self) -> list[dict[str, str]]: ...
    def logs(self, service: str, lines: int) -> str: ...
    def gateway_health(self) -> dict[str, Any]: ...
    def restart(self, service: str) -> str: ...


class DockerComposeBackend:
    def __init__(self, gateway_url: str = "http://127.0.0.1:4000") -> None:
        self.gateway_url = gateway_url

    def _compose(self, *args: str, timeout: int = 60) -> str:
        # Fixed argument list, no shell: arguments cannot inject commands.
        r = subprocess.run(
            ["docker", "compose", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip()[:300] or f"docker compose exited {r.returncode}")
        return r.stdout

    def services(self) -> list[str]:
        return self._compose("config", "--services").split()

    def status(self) -> list[dict[str, str]]:
        rows = []
        for line in self._compose("ps", "--all", "--format", "json").splitlines():
            if line.strip():
                c = json.loads(line)
                rows.append(
                    {
                        "service": c.get("Service", ""),
                        "state": c.get("State", ""),
                        "health": c.get("Health", "") or "n/a",
                        "status": c.get("Status", ""),
                    }
                )
        return rows

    def logs(self, service: str, lines: int) -> str:
        return self._compose("logs", "--no-color", "--no-log-prefix", "--timestamps", "--tail", str(lines), service)

    def gateway_health(self) -> dict[str, Any]:
        return probe_gateway(self.gateway_url)

    def restart(self, service: str) -> str:
        self._compose("restart", service, timeout=120)
        return f"restarted {service}"


class KubernetesBackend:
    """The cluster, seen through the infra-agent ServiceAccount's kubeconfig."""

    LABEL = "app.kubernetes.io/name"

    def __init__(
        self,
        kubeconfig: Path = ROOT / "deploy" / ".kube" / "infra-agent.kubeconfig",
        gateway_url: str = "http://127.0.0.1:4000",
    ) -> None:
        if not kubeconfig.exists():
            raise FileNotFoundError(f"{kubeconfig} not found: run `bash deploy/up.sh` first")
        self.kubeconfig = kubeconfig
        self.gateway_url = gateway_url

    def _kubectl(self, *args: str, timeout: int = 60) -> str:
        # Fixed argument list, no shell, and never the admin kubeconfig.
        r = subprocess.run(
            ["kubectl", "--kubeconfig", str(self.kubeconfig), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip()[:300] or f"kubectl exited {r.returncode}")
        return r.stdout

    def _workloads(self) -> dict[str, str]:
        items = json.loads(self._kubectl("get", "deployments,statefulsets", "-o", "json"))["items"]
        return {i["metadata"]["name"]: i["kind"].lower() for i in items}

    def services(self) -> list[str]:
        return sorted(self._workloads())

    def status(self) -> list[dict[str, str]]:
        pods = json.loads(self._kubectl("get", "pods", "-o", "json"))["items"]
        rows = []
        for name in self.services():
            mine = [
                p
                for p in pods
                if p["metadata"].get("labels", {}).get(self.LABEL) == name
                and not p["metadata"].get("deletionTimestamp")  # pods being replaced
            ]
            if not mine:
                rows.append({"service": name, "state": "missing", "health": "n/a", "status": "no pods"})
                continue
            for p in mine:
                cs = p["status"].get("containerStatuses") or []
                waiting = [c["state"]["waiting"].get("reason", "") for c in cs if "waiting" in c.get("state", {})]
                last = [
                    c["lastState"]["terminated"].get("reason", "")
                    for c in cs
                    if "terminated" in c.get("lastState", {})
                ]
                restarts = sum(c.get("restartCount", 0) for c in cs)
                phase = p["status"].get("phase", "Unknown")
                rows.append(
                    {
                        "service": name,
                        "state": waiting[0] if waiting else ("running" if phase == "Running" else phase.lower()),
                        "health": "healthy" if cs and all(c.get("ready") for c in cs) else "unhealthy",
                        "status": f"pod {p['metadata']['name']}, restarts {restarts}"
                        + (f", last exit: {last[0]}" if last else ""),
                    }
                )
        return rows

    def logs(self, service: str, lines: int) -> str:
        kind = self._workloads()[service]
        return self._kubectl("logs", f"{kind}/{service}", "--tail", str(lines), "--timestamps")

    def gateway_health(self) -> dict[str, Any]:
        return probe_gateway(self.gateway_url)

    def restart(self, service: str) -> str:
        # Deleting the pod is the narrowest restart: its controller recreates it
        # from an unchanged spec. The agent's role cannot edit the spec itself.
        out = self._kubectl("delete", "pod", "-l", f"{self.LABEL}={service}", "--wait=false")
        return out.strip() or f"no pods found for {service}"


def probe_gateway(url: str) -> dict[str, Any]:
    try:
        with urllib.request.urlopen(f"{url}/health/readiness", timeout=5) as r:
            return {"reachable": True, "http": r.status, **json.load(r)}
    except urllib.error.HTTPError as e:
        return {"reachable": True, "http": e.code}
    except Exception as e:  # connection refused, timeout
        return {"reachable": False, "error": type(e).__name__}


# --------------------------------------------------------------------------- runbooks


def _runbooks() -> dict[str, str]:
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(RUNBOOKS.glob("*.md"))}


def search_runbooks(query: str, limit: int = 2) -> list[tuple[str, str]]:
    """Keyword search: rank runbooks by how many query words they contain."""
    words = {w for w in re.findall(r"[a-z0-9]+", query.lower()) if len(w) > 2}
    scored = []
    for name, text in _runbooks().items():
        body = text.lower()
        score = sum(body.count(w) for w in words) + 5 * sum(w in name for w in words)
        if score:
            scored.append((score, name, text))
    scored.sort(reverse=True)
    return [(name, text) for _, name, text in scored[:limit]]


# --------------------------------------------------------------------------- policy


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    run: Callable[..., str]
    writes: bool = False

    def schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": self.parameters},
        }


Approver = Callable[[str], bool]


def deny_all(_: str) -> bool:
    return False


def untrusted(tool: str, text: str) -> str:
    """Mark tool output as data. Strip any attempt to close the wrapper early."""
    text = text.replace("</tool_output", "</tool-output")
    if len(text) > MAX_OUTPUT_CHARS:
        text = "...(truncated)...\n" + text[-MAX_OUTPUT_CHARS:]
    return f'<tool_output tool="{tool}" trust="untrusted">\n{text}\n</tool_output>'


def unwrap(wrapped: str) -> str:
    """Inverse of `untrusted`, for code (not the model) that reads a tool result."""
    return wrapped.split("\n", 1)[1].rsplit("\n", 1)[0]


@dataclass
class ToolExecutor:
    backend: Backend
    approve: Approver = deny_all
    audit_path: Path | None = ROOT / "logs" / "agent-audit.jsonl"
    session: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._allowed_services = set(self.backend.services())
        self.tools = {t.name: t for t in self._build()}

    # ---- tool definitions

    def _service_param(self) -> dict[str, Any]:
        return {"type": "string", "enum": sorted(self._allowed_services), "description": "Service name"}

    def _build(self) -> list[Tool]:
        return [
            Tool(
                "list_services",
                "List every service of the platform with its state and health. Start here.",
                {"type": "object", "properties": {}},
                lambda: json.dumps(self.backend.status(), indent=1),
            ),
            Tool(
                "get_logs",
                f"Read the most recent log lines of one service (max {MAX_LOG_LINES}). "
                "The gateway's service name is litellm.",
                {
                    "type": "object",
                    "properties": {
                        "service": self._service_param(),
                        "lines": {"type": "integer", "description": f"How many lines, default {DEFAULT_LOG_LINES}"},
                    },
                    "required": ["service"],
                },
                lambda service, lines=DEFAULT_LOG_LINES: self.backend.logs(service, lines) or "(no log lines)",
            ),
            Tool(
                "check_gateway",
                "Health probe: does the gateway answer, is its database connected. Does not return logs.",
                {"type": "object", "properties": {}},
                lambda: json.dumps(self.backend.gateway_health()),
            ),
            Tool(
                "search_runbooks",
                "Search the team's runbooks for the fix to a symptom or error message.",
                {
                    "type": "object",
                    "properties": {"query": {"type": "string", "description": "Symptom, error text or service name"}},
                    "required": ["query"],
                },
                lambda query: "\n\n".join(f"## runbook: {n}\n{t}" for n, t in search_runbooks(query))
                or "(no matching runbook)",
            ),
            Tool(
                "restart_service",
                "Restart one service. Changes the system: a human must approve it first.",
                {
                    "type": "object",
                    "properties": {
                        "service": self._service_param(),
                        "reason": {"type": "string", "description": "Why the restart is needed, shown to the human"},
                    },
                    "required": ["service", "reason"],
                },
                lambda service, reason="": self.backend.restart(service),
                writes=True,
            ),
        ]

    def schemas(self) -> list[dict[str, Any]]:
        return [t.schema() for t in self.tools.values()]

    # ---- validation

    def _validate(self, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
        props = tool.parameters.get("properties", {})
        unknown = set(args) - set(props)
        if unknown:
            raise ValueError(f"unknown argument(s): {', '.join(sorted(unknown))}")
        missing = [p for p in tool.parameters.get("required", []) if p not in args]
        if missing:
            raise ValueError(f"missing argument(s): {', '.join(missing)}")
        clean = dict(args)
        if "service" in clean and clean["service"] not in self._allowed_services:
            raise ValueError(f"service not allowed: {str(clean['service'])[:40]!r}")
        if "lines" in clean:
            try:
                clean["lines"] = max(1, min(int(clean["lines"]), MAX_LOG_LINES))
            except (TypeError, ValueError):
                clean["lines"] = DEFAULT_LOG_LINES
        for k in ("query", "reason"):
            if k in clean:
                clean[k] = str(clean[k])[:300]
        return clean

    # ---- execution

    def execute(self, name: str, raw_args: str | dict[str, Any] | None) -> str:
        started = time.monotonic()
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session": self.session,
            "tool": name[:60],
        }
        try:
            tool = self.tools.get(name)
            if tool is None:
                raise ValueError(f"unknown tool: {name[:60]!r}")
            record["writes"] = tool.writes
            args = raw_args if isinstance(raw_args, dict) else json.loads(raw_args or "{}")
            if not isinstance(args, dict):
                raise ValueError("arguments must be a JSON object")
            args = self._validate(tool, args)
            record["args"] = args

            if tool.writes:
                summary = f"{tool.name}({', '.join(f'{k}={v!r}' for k, v in args.items())})"
                approved = bool(self.approve(summary))
                record["approved"] = approved
                if not approved:
                    record["outcome"] = "denied"
                    return untrusted(name, "DENIED: the operator did not approve this action. Do not retry it; "
                                           "tell the operator what you would do and why.")

            output = tool.run(**args)
            record["outcome"] = "ok"
            record["output_chars"] = len(output)
            record["output_sha256"] = hashlib.sha256(output.encode()).hexdigest()[:16]
            return untrusted(name, output)
        except Exception as e:
            record["outcome"] = "error"
            record["error"] = f"{type(e).__name__}: {e}"[:200]
            return untrusted(name, f"ERROR: {record['error']}")
        finally:
            record["ms"] = int((time.monotonic() - started) * 1000)
            self.calls.append(record)
            if self.audit_path is not None:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
