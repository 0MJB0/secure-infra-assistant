# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Security checks for the Kubernetes deployment.

Run after `bash deploy/up.sh`:

    uv run scripts/k8s_test.py              # cluster controls
    uv run scripts/k8s_test.py --self-heal  # also freezes a Presidio process and waits
                                            # for Kubernetes to restart it (~2 min)

The gateway's own behaviour (auth, masking, limits, fail-closed) is covered by
`STACK=k8s uv run scripts/smoke_test.py --fail-closed`, against the same cluster.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NS = "sia"
PROBE_NS = "sia-probe"
ADMIN = ["kubectl", "--context", "k3d-sia"]
AGENT_KUBECONFIG = ROOT / "deploy" / ".kube" / "infra-agent.kubeconfig"
AGENT_SA = f"system:serviceaccount:{NS}:infra-agent"
OLLAMA_IP, OLLAMA_PORT = "192.168.65.254", 11434

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def kubectl(*args: str, check_rc: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    r = subprocess.run([*ADMIN, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r


def pod_of(app: str) -> str:
    return kubectl("-n", NS, "get", "pod", "-l", f"app.kubernetes.io/name={app}", "-o", "jsonpath={.items[0].metadata.name}").stdout


def can_connect_from(app: str, host: str, port: int) -> bool:
    """TCP connect from inside a platform pod (both images ship Python)."""
    code = f"import socket; socket.create_connection(({host!r}, {port}), timeout=3).close()"
    r = kubectl("-n", NS, "exec", pod_of(app), "--", "python", "-c", code, check_rc=False, timeout=30)
    return r.returncode == 0


# --------------------------------------------------------------------------- checks


def check_workloads() -> None:
    pods = json.loads(kubectl("-n", NS, "get", "pods", "-o", "json").stdout)["items"]
    ready = {
        p["metadata"]["labels"].get("app.kubernetes.io/name"): all(c.get("ready") for c in p["status"].get("containerStatuses", []))
        for p in pods
    }
    expected = {"litellm", "postgres", "presidio-analyzer", "presidio-anonymizer"}
    check("All workloads are ready", expected <= {k for k, v in ready.items() if v}, ", ".join(f"{k}={v}" for k, v in sorted(ready.items())))

    unpinned = [
        c["image"]
        for p in pods
        for c in p["spec"].get("containers", []) + p["spec"].get("initContainers", [])
        if "@sha256:" not in c["image"]
    ]
    check("Every container image is pinned by digest", not unpinned, ", ".join(unpinned) or "all pinned")


def check_pod_security() -> None:
    label = kubectl("get", "ns", NS, "-o", "jsonpath={.metadata.labels.pod-security\\.kubernetes\\.io/enforce}").stdout
    bad_pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "privileged-probe"},
        "spec": {"containers": [{"name": "x", "image": "curlimages/curl:8.11.1", "securityContext": {"privileged": True}}]},
    }
    r = subprocess.run(
        [*ADMIN, "-n", NS, "apply", "--dry-run=server", "-f", "-"],
        input=json.dumps(bad_pod),
        capture_output=True,
        text=True,
    )
    check(
        "Pod Security 'restricted' rejects a privileged pod",
        label == "restricted" and r.returncode != 0 and "PodSecurity" in r.stderr,
        f"enforce={label}; " + (r.stderr.strip().splitlines()[0][:90] if r.stderr else "accepted!"),
    )


def check_network_policies() -> None:
    # Probe from a namespace without policies, so the probe's own egress is open
    # and any block comes from the target's ingress policy.
    kubectl("create", "namespace", PROBE_NS, check_rc=False)
    try:
        kubectl(
            "-n", PROBE_NS, "run", "probe", "--image=curlimages/curl:8.11.1", "--restart=Never",
            "--command", "--", "sleep", "600",
        )
        kubectl("-n", PROBE_NS, "wait", "--for=condition=Ready", "pod/probe", "--timeout=120s")

        def probe(host: str, port: int) -> bool:
            r = kubectl(
                "-n", PROBE_NS, "exec", "probe", "--", "curl", "-s", "-o", "/dev/null", "-m", "4",
                f"http://{host}.{NS}.svc.cluster.local:{port}/", check_rc=False, timeout=30,
            )
            # The policy controller (kube-router) rejects blocked connections
            # (curl exit 7) or drops them (exit 28, timeout). Anything else,
            # even an HTTP error or an empty reply, means the TCP connection opened.
            return r.returncode not in (7, 28)

        check("Probe outside the namespace reaches the gateway (control)", probe("litellm", 4000))
        check("Postgres refuses everyone but the gateway", not probe("postgres", 5432))
        check("Presidio refuses everyone but the gateway", not probe("presidio-analyzer", 3000))
    finally:
        kubectl("delete", "namespace", PROBE_NS, "--wait=false", check_rc=False)

    check(
        "Gateway reaches its dependencies",
        can_connect_from("litellm", "postgres", 5432) and can_connect_from("litellm", "presidio-analyzer", 3000),
    )
    check("Gateway reaches the model server on the host", can_connect_from("litellm", OLLAMA_IP, OLLAMA_PORT))
    check("Gateway cannot reach the internet", not can_connect_from("litellm", "1.1.1.1", 443))
    check(
        "Presidio cannot reach the internet or the database",
        not can_connect_from("presidio-analyzer", "1.1.1.1", 443)
        and not can_connect_from("presidio-analyzer", "postgres", 5432),
    )


def check_agent_rbac() -> None:
    allowed = [("list", "pods"), ("get", "pods/log"), ("list", "deployments"), ("delete", "pods")]
    denied = [
        ("get", "secrets"),
        ("list", "configmaps"),
        ("create", "pods/exec"),
        ("create", "pods"),
        ("patch", "deployments"),
        ("delete", "deployments"),
        ("delete", "persistentvolumeclaims"),
    ]

    def can(verb: str, res: str, ns: str = NS) -> bool:
        return kubectl("auth", "can-i", verb, res, "-n", ns, "--as", AGENT_SA, check_rc=False).stdout.strip() == "yes"

    got_allowed = [f"{v} {r}" for v, r in allowed if can(v, r)]
    check("Agent can read pods, logs, workloads and delete pods", len(got_allowed) == len(allowed), ", ".join(got_allowed))
    leaks = [f"{v} {r}" for v, r in denied if can(v, r)]
    check("Agent cannot read secrets, exec, create pods or change workloads", not leaks, "leaks: " + ", ".join(leaks) if leaks else f"{len(denied)} denied")
    outside = can("list", "pods", "kube-system")
    check("Agent has no rights outside its namespace", not outside)

    # Same thing with the real token the agent uses, not impersonation.
    r = subprocess.run(
        ["kubectl", "--kubeconfig", str(AGENT_KUBECONFIG), "get", "secrets"],
        capture_output=True,
        text=True,
    )
    check("Agent's own token is refused secrets", r.returncode != 0 and "Forbidden" in r.stderr, r.stderr.strip()[:80])


def check_agent_backend() -> None:
    sys.path.insert(0, str(ROOT / "agent"))
    from tools import KubernetesBackend

    b = KubernetesBackend(AGENT_KUBECONFIG)
    rows = b.status()
    logs = b.logs("litellm", 5)
    check(
        "Agent's Kubernetes backend reads state and logs",
        {r["service"] for r in rows} >= {"litellm", "postgres"} and bool(logs.strip()),
        ", ".join(f"{r['service']}={r['health']}" for r in rows),
    )


def check_self_heal() -> None:
    """The anonymizer once hung at boot and Docker left it hung. Freeze it here and
    expect the liveness probe to make Kubernetes restart it."""
    pod = pod_of("presidio-anonymizer")
    before = int(kubectl("-n", NS, "get", "pod", pod, "-o", "jsonpath={.status.containerStatuses[0].restartCount}").stdout or 0)
    # SIGSTOP the gunicorn worker (not PID 1: the kernel ignores signals sent to a
    # container's init from inside, and the worker is what serves requests). The
    # process stays alive but stops answering, like the deadlock we saw.
    freeze = (
        "for d in /proc/[0-9]*; do p=${d#/proc/}; [ \"$p\" = 1 ] && continue; "
        "case \"$(tr '\\0' ' ' < $d/cmdline 2>/dev/null)\" in */python*gunicorn*) kill -STOP $p;; esac; done"
    )
    # The exec session can stay attached until the container is killed (exit 137).
    kubectl("-n", NS, "exec", pod, "--", "sh", "-c", freeze, check_rc=False, timeout=200)
    print("  froze presidio-anonymizer, waiting for the liveness probe ...")
    deadline = time.monotonic() + 180
    after = before
    while time.monotonic() < deadline and after == before:
        time.sleep(10)
        after = int(kubectl("-n", NS, "get", "pod", pod, "-o", "jsonpath={.status.containerStatuses[0].restartCount}").stdout or 0)
    kubectl("-n", NS, "rollout", "status", "deployment/presidio-anonymizer", "--timeout=180s", check_rc=False)
    check("A hung Presidio is restarted by Kubernetes", after > before, f"restarts {before} -> {after}")


def main() -> int:
    check_workloads()
    check_pod_security()
    check_network_policies()
    check_agent_rbac()
    check_agent_backend()
    if "--self-heal" in sys.argv[1:]:
        check_self_heal()
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
