#!/usr/bin/env bash
# Deploy the platform to a local k3d cluster.
#
#   bash deploy/up.sh
#
# Idempotent: run it again after changing the chart or litellm/config.yaml.
# Needs: k3d, kubectl, helm, and a filled-in .env.
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER=sia
NS=sia
SECRET=sia-secrets
AGENT_KUBECONFIG=deploy/.kube/infra-agent.kubeconfig

# 1. Cluster. API server and gateway bound to 127.0.0.1 only (k3d's default
#    API binding is 0.0.0.0, which would expose the cluster to the LAN).
if ! k3d cluster list -o json | grep -q "\"name\":\"$CLUSTER\""; then
  k3d cluster create "$CLUSTER" --servers 1 --agents 0 \
    --api-port 127.0.0.1:6550 \
    -p "127.0.0.1:4000:4000@loadbalancer" \
    --k3s-arg "--disable=traefik@server:0" \
    --wait
fi
kubectl config use-context "k3d-$CLUSTER" >/dev/null

# 2. Namespace with the "restricted" Pod Security Standard: the API server
#    rejects pods that run as root, escalate privileges or keep capabilities.
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label namespace "$NS" --overwrite \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest >/dev/null

# 3. Secret from .env: only the three values the platform needs. Nothing
#    secret goes through Helm values or into the chart.
env_value() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
kubectl -n "$NS" create secret generic "$SECRET" \
  --from-literal=LITELLM_MASTER_KEY="$(env_value LITELLM_MASTER_KEY)" \
  --from-literal=LITELLM_SALT_KEY="$(env_value LITELLM_SALT_KEY)" \
  --from-literal=POSTGRES_PASSWORD="$(env_value POSTGRES_PASSWORD)" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# 4. The platform.
helm upgrade --install sia deploy/helm/secure-infra-assistant -n "$NS" \
  --set-file litellmConfig=litellm/config.yaml \
  --set-file presidioRecognizers=litellm/presidio-recognizers.json \
  --wait --timeout 15m

# 5. A kubeconfig for the agent: its own ServiceAccount, a token that expires
#    in 8 hours, and nothing else. The agent never uses the admin config.
mkdir -p "$(dirname "$AGENT_KUBECONFIG")"
TOKEN=$(kubectl -n "$NS" create token infra-agent --duration=8h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
cat > "$AGENT_KUBECONFIG" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: $CLUSTER
    cluster: {server: "$SERVER", certificate-authority-data: "$CA"}
users:
  - name: infra-agent
    user: {token: "$TOKEN"}
contexts:
  - name: infra-agent
    context: {cluster: $CLUSTER, user: infra-agent, namespace: $NS}
current-context: infra-agent
EOF
chmod 600 "$AGENT_KUBECONFIG"

# 6. Register the agent's virtual key (from .env) with this gateway too, so the
#    same key works against compose and k8s. Same limits as create_agent_key.py.
AGENT_KEY=$(env_value INFRA_AGENT_KEY || true)
if [ -n "$AGENT_KEY" ]; then
  code=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:4000/key/generate \
    -H "Authorization: Bearer $(env_value LITELLM_MASTER_KEY)" -H "Content-Type: application/json" \
    -d "{\"key\":\"$AGENT_KEY\",\"key_alias\":\"infra-agent\",\"models\":[\"local-chat\"],\"rpm_limit\":30,\"max_budget\":5,\"metadata\":{\"team\":\"infra\",\"purpose\":\"on-call agent\"}}")
  case "$code" in
    200) echo "Registered the agent's key with the gateway." ;;
    400) echo "Agent's key already registered." ;;
    *)   echo "Could not register the agent's key (HTTP $code)." ;;
  esac
else
  echo "INFRA_AGENT_KEY not in .env: run 'uv run scripts/create_agent_key.py' to create one."
fi

kubectl -n "$NS" get pods
echo
echo "Gateway: http://127.0.0.1:4000"
echo "Agent:   AGENT_BACKEND=k8s uv run agent/infra_agent.py \"...\"   (token valid 8h; rerun this script to renew)"
