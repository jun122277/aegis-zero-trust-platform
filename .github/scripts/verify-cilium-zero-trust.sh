#!/usr/bin/env bash
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cluster_name="${KIND_CLUSTER_NAME:-aegis-cilium}"
registry_name="aegis-kind-registry"
registry_port="5000"
cilium_version="1.16.5"
work_dir="$(mktemp -d)"

cleanup() {
  kind delete cluster --name "$cluster_name" >/dev/null 2>&1 || true
  docker rm --force "$registry_name" >/dev/null 2>&1 || true
  rm -rf "$work_dir"
}
trap cleanup EXIT

echo "1/7 Starting local loopback OCI registry & kind Kubernetes 1.32 cluster (disableDefaultCNI=true)..."
docker rm --force "$registry_name" >/dev/null 2>&1 || true
docker run -d --restart=always \
  -p "127.0.0.1:${registry_port}:5000" \
  --network bridge \
  --name "$registry_name" \
  mirror.gcr.io/library/registry:2 >/dev/null

cat >"${work_dir}/kind-cilium.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: iptables
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF

kind delete cluster --name "$cluster_name" >/dev/null 2>&1 || true
kind create cluster \
  --name "$cluster_name" \
  --image kindest/node:v1.32.2 \
  --config "${work_dir}/kind-cilium.yaml"

if [ "$(docker inspect -f='{{json .NetworkSettings.Networks.kind}}' "$registry_name")" = "null" ]; then
  docker network connect "kind" "$registry_name"
fi

for node in $(kind get nodes --name "$cluster_name"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/localhost:${registry_port}"
  cat <<EOF | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/localhost:${registry_port}/hosts.toml"
[host."http://${registry_name}:5000"]
EOF
done

echo "2/7 Installing Cilium ${cilium_version} (eBPF + Envoy L7 HTTP proxy)..."
helm repo add cilium https://helm.cilium.io/ >/dev/null
helm repo update cilium >/dev/null
helm install cilium cilium/cilium \
  --version "$cilium_version" \
  --namespace kube-system \
  --set image.pullPolicy=IfNotPresent \
  --set ipam.mode=kubernetes \
  --set operator.replicas=1 \
  --set l7Proxy=true \
  --set envoy.enabled=true >/dev/null

kubectl -n kube-system rollout status deploy/cilium-operator --timeout=180s
kubectl -n kube-system rollout status ds/cilium --timeout=180s
if kubectl -n kube-system get ds cilium-envoy >/dev/null 2>&1; then
  kubectl -n kube-system rollout status ds/cilium-envoy --timeout=180s
fi
kubectl wait --for=condition=Ready nodes --all --timeout=180s
kubectl -n kube-system rollout status deploy/coredns --timeout=180s

echo "3/7 Verifying Kubernetes 1.32 CEL ValidatingAdmissionPolicy & PSA restricted controls..."
bash "$root/.github/scripts/verify-kubernetes-admission.sh"

echo "4/7 Applying Cilium Zero-Trust & No-Kill Quarantine manifests and auditing with Go netpolicy-guard..."
kubectl apply -f "$root/deploy/kubernetes/network/"
audit_report="$(kubectl get svc,networkpolicy,ciliumnetworkpolicy -n aegis -o json \
  | go run "$root/cmd/netpolicy-guard" -namespace aegis)"
echo "Verified live cluster netpolicy-guard report: ${audit_report}"

echo "5/7 Building & digest-pinning Distroless order-api and netprobe images..."
order_tag="localhost:${registry_port}/aegis/order-api:ci"
probe_tag="localhost:${registry_port}/aegis/netprobe:ci"

docker build --tag "$order_tag" --file "$root/apps/order-api/Dockerfile" "$root" >/dev/null
docker push "$order_tag" >/dev/null
order_digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$order_tag")"

docker build --tag "$probe_tag" --file "$root/apps/netprobe/Dockerfile" "$root" >/dev/null
docker push "$probe_tag" >/dev/null
probe_digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$probe_tag")"

echo "Pinned order-api: ${order_digest_ref}"
echo "Pinned netprobe:  ${probe_digest_ref}"

cat >"${work_dir}/workloads.yaml" <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: order-api-a
  namespace: aegis
  labels:
    app.kubernetes.io/name: order-api
    security.aegis.io/traffic: active
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: order-api
      image: ${order_digest_ref}
      ports:
        - containerPort: 8080
          protocol: TCP
      readinessProbe:
        exec:
          command: ["/app/order-api", "-healthcheck", "-healthcheck-port=8080"]
        initialDelaySeconds: 1
        periodSeconds: 2
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
---
apiVersion: v1
kind: Pod
metadata:
  name: order-api-b
  namespace: aegis
  labels:
    app.kubernetes.io/name: order-api
    security.aegis.io/traffic: active
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: order-api
      image: ${order_digest_ref}
      ports:
        - containerPort: 8080
          protocol: TCP
      readinessProbe:
        exec:
          command: ["/app/order-api", "-healthcheck", "-healthcheck-port=8080"]
        initialDelaySeconds: 1
        periodSeconds: 2
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
---
apiVersion: v1
kind: Pod
metadata:
  name: gateway-client
  namespace: aegis
  labels:
    app.kubernetes.io/name: aegis-gateway
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: netprobe
      image: ${probe_digest_ref}
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
---
apiVersion: v1
kind: Pod
metadata:
  name: rogue-lateral-pod
  namespace: aegis
  labels:
    app.kubernetes.io/name: untrusted-worker
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: netprobe
      image: ${probe_digest_ref}
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF

kubectl apply -f "${work_dir}/workloads.yaml"
kubectl -n aegis wait --for=condition=Ready \
  pod/order-api-a pod/order-api-b pod/gateway-client pod/rogue-lateral-pod \
  --timeout=120s

pod_a_ip="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.podIP}')"
pod_b_ip="$(kubectl -n aegis get pod order-api-b -o jsonpath='{.status.podIP}')"
pod_a_uid="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.metadata.uid}')"

echo "6/7 Verifying Cilium L7 HTTP allow/deny, lateral default-deny, and Cloud IMDS 169.254.169.254 block..."
l7_ready="false"
for _ in $(seq 1 20); do
  if kubectl -n aegis exec gateway-client -- /app/netprobe \
    -method GET \
    -url "http://order-api.aegis.svc.cluster.local:8080/healthz" \
    -expect-status 200 \
    -timeout 3s >/dev/null 2>&1; then
    l7_ready="true"
    break
  fi
  sleep 1
done
if [[ "$l7_ready" != "true" ]]; then
  echo "::error::Authorized gateway-client failed to reach order-api /healthz over Cilium L7 policy." >&2
  exit 1
fi

kubectl -n aegis exec gateway-client -- /app/netprobe \
  -method POST \
  -url "http://order-api.aegis.svc.cluster.local:8080/v1/orders" \
  -body '{"customer_id":"cust_cilium","sku":"aegis_l7","quantity":1,"unit_price_cents":1500,"currency":"USD","payment_token":"tok_cilium_verified_123"}' \
  -expect-status 201 \
  -timeout 3s

kubectl -n aegis exec gateway-client -- /app/netprobe \
  -method GET \
  -url "http://${pod_a_ip}:8080/healthz" \
  -expect-status 200 \
  -timeout 3s

# Cilium Envoy L7 negative control: unapproved DELETE /admin/wipe must return HTTP 403 from Cilium L7 proxy.
kubectl -n aegis exec gateway-client -- /app/netprobe \
  -method DELETE \
  -url "http://order-api.aegis.svc.cluster.local:8080/admin/wipe" \
  -expect-status 403 \
  -timeout 3s

# Zero-trust lateral movement negative control: rogue-lateral-pod must be dropped by default-deny.
if kubectl -n aegis exec rogue-lateral-pod -- /app/netprobe \
  -method GET \
  -url "http://${pod_a_ip}:8080/healthz" \
  -expect-status 200 \
  -timeout 2s >/dev/null 2>&1; then
  echo "::error::rogue-lateral-pod unexpectedly bypassed Cilium default-deny to reach order-api-a!" >&2
  exit 1
fi

# Cloud IMDS negative control (T1552.005): egress to 169.254.169.254:80 must be dropped by egressDeny.
if kubectl -n aegis exec gateway-client -- /app/netprobe \
  -method GET \
  -url "http://169.254.169.254:80/latest/meta-data/" \
  -expect-status 200 \
  -timeout 2s >/dev/null 2>&1; then
  echo "::error::gateway-client unexpectedly reached Cloud IMDS 169.254.169.254!" >&2
  exit 1
fi

echo "7/7 Verifying live No-Kill Pod Quarantine (quarantine=isolated + traffic=drained)..."
kubectl -n aegis label pod order-api-a \
  security.aegis.io/quarantine=isolated \
  security.aegis.io/traffic=drained \
  --overwrite

drained="false"
for _ in $(seq 1 20); do
  ep_ips="$(kubectl -n aegis get endpointslices -l kubernetes.io/service-name=order-api -o jsonpath='{.items[*].endpoints[*].addresses[*]}')"
  if [[ " ${ep_ips} " == *" ${pod_b_ip} "* && " ${ep_ips} " != *" ${pod_a_ip} "* ]]; then
    drained="true"
    break
  fi
  sleep 1
done
if [[ "$drained" != "true" ]]; then
  echo "::error::Service EndpointSlice did not drain quarantined order-api-a (${pod_a_ip}). Current endpoints: ${ep_ips:-none}" >&2
  exit 1
fi

# Wait briefly for Cilium endpoint policy revision on order-api-a, then assert direct Pod IP is unreachable.
isolated="false"
for _ in $(seq 1 15); do
  if ! kubectl -n aegis exec gateway-client -- /app/netprobe \
    -method GET \
    -url "http://${pod_a_ip}:8080/healthz" \
    -expect-status 200 \
    -timeout 2s >/dev/null 2>&1; then
    isolated="true"
    break
  fi
  sleep 1
done
if [[ "$isolated" != "true" ]]; then
  echo "::error::Quarantined pod order-api-a (${pod_a_ip}) remained reachable after quarantine=isolated patch!" >&2
  exit 1
fi

# Service traffic must continue uninterrupted via healthy replica order-api-b.
kubectl -n aegis exec gateway-client -- /app/netprobe \
  -method GET \
  -url "http://order-api.aegis.svc.cluster.local:8080/healthz" \
  -expect-status 200 \
  -timeout 3s

# No-Kill forensic preservation assertion: order-api-a must remain Running with identical UID and 0 restarts.
post_phase="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.phase}')"
post_uid="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.metadata.uid}')"
post_restarts="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.containerStatuses[0].restartCount}')"

if [[ "$post_phase" != "Running" || "$post_uid" != "$pod_a_uid" || "$post_restarts" != "0" ]]; then
  echo "::error::No-Kill invariant violated on quarantined order-api-a! phase=${post_phase} uid=${post_uid} (expected ${pod_a_uid}) restarts=${post_restarts}" >&2
  exit 1
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Cilium eBPF & L7 Zero-Trust Network + No-Kill Quarantine Verification"
    echo "- **Cluster**: Kubernetes \`v1.32.2\` (\`disableDefaultCNI: true\`) + **Cilium \`v${cilium_version}\`** (eBPF + Envoy L7)"
    echo "- **Native Admission**: CEL \`ValidatingAdmissionPolicy\` + PSA \`restricted\` (1 positive + 8 negatives + 4 live Distroless pods)"
    echo "- **L7 HTTP Allow/Deny**: \`GET /healthz\` (\`200\`) & \`POST /v1/orders\` (\`201\`) allowed; unapproved \`DELETE /admin/wipe\` blocked with Cilium L7 **\`403 Forbidden\`**"
    echo "- **Lateral & IMDS Containment**: Unapproved pod lateral movement dropped; Cloud IMDS \`169.254.169.254/32\` egress dropped"
    echo "- **No-Kill Quarantine (\`order-api-a\`)**: Drained from \`EndpointSlice\` (traffic served by \`order-api-b\`), direct Pod IP \`${pod_a_ip}\` severed, process kept **\`Running\`** (\`UID=${post_uid}\`, \`restarts=0\`) for volatile forensics"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "Cilium Zero-Trust L7, IMDS block, and No-Kill quarantine verification passed."
