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

echo "1/8 Starting local loopback OCI registry & kind Kubernetes 1.32 cluster (disableDefaultCNI=true)..."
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

echo "2/8 Installing Cilium ${cilium_version} (eBPF + Envoy L7 HTTP proxy)..."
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

echo "3/8 Verifying Kubernetes 1.32 CEL ValidatingAdmissionPolicy & PSA restricted controls..."
bash "$root/.github/scripts/verify-kubernetes-admission.sh"

echo "4/8 Applying Cilium Zero-Trust, Gateway API v1 Canary, Falco rules & least-privilege RBAC..."
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml >/dev/null
kubectl wait --for=condition=Established \
  crd/gatewayclasses.gateway.networking.k8s.io \
  crd/gateways.gateway.networking.k8s.io \
  crd/httproutes.gateway.networking.k8s.io \
  --timeout=60s >/dev/null

kubectl apply -f "$root/deploy/kubernetes/network/"
kubectl apply -f "$root/deploy/kubernetes/gateway/"
audit_report="$(kubectl get svc,networkpolicy,ciliumnetworkpolicy -n aegis -o json \
  | go run "$root/cmd/netpolicy-guard" -namespace aegis)"
echo "Verified live cluster netpolicy-guard report: ${audit_report}"

canary_audit_report="$(kubectl get gateway,httproute -n aegis -o json \
  | go run "$root/cmd/canary-guard" -mode=audit -namespace=aegis)"
echo "Verified live cluster Gateway API canary-guard report: ${canary_audit_report}"

python3 - "$root/deploy/observability/prometheus-amp-slo-rules.yaml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
alerts = set(re.findall(r"^\s*-\s*alert:\s*([A-Za-z0-9_]+)\s*$", text, re.M))
required = {
    "AegisOrderAPISLOFastBurn14x4",
    "AegisOrderAPISLOSlowBurn6x0",
    "AegisSecurityAgentHeartbeatMissing",
    "AegisCanaryRuntimeQuarantineStopCondition",
}
missing = required - alerts
if missing or "absent_over_time(aegis_quarantine_controller_heartbeat_timestamp_seconds[2m])" not in text:
    raise SystemExit(f"Invalid SLO/Heartbeat PromQL rule group; missing={missing}")
print(f"Verified Prometheus/AMP SLO & Heartbeat rules: {sorted(alerts)}")
PY

kubectl apply -f "$root/deploy/kubernetes/quarantine-controller/"
kubectl apply -f "$root/deploy/kubernetes/falco/falco-custom-rules.yaml"

qctrl_sa="system:serviceaccount:aegis-system:quarantine-controller"
can_get_aegis="$(kubectl auth can-i get pods -n aegis --as="$qctrl_sa" || true)"
can_patch_aegis="$(kubectl auth can-i patch pods -n aegis --as="$qctrl_sa" || true)"
can_delete_aegis="$(kubectl auth can-i delete pods -n aegis --as="$qctrl_sa" || true)"
can_patch_kubesys="$(kubectl auth can-i patch pods -n kube-system --as="$qctrl_sa" || true)"
can_get_secrets="$(kubectl auth can-i get secrets -n aegis --as="$qctrl_sa" || true)"

if [[ "$can_get_aegis" != "yes" || "$can_patch_aegis" != "yes" || "$can_delete_aegis" != "no" || "$can_patch_kubesys" != "no" || "$can_get_secrets" != "no" ]]; then
  echo "::error::Quarantine controller least-privilege RBAC check failed: get_aegis=${can_get_aegis} patch_aegis=${can_patch_aegis} delete_aegis=${can_delete_aegis} patch_kubesystem=${can_patch_kubesys} get_secrets=${can_get_secrets}" >&2
  exit 1
fi
echo "Verified least-privilege RBAC: pods get/patch=yes, delete=no, kube-system=no, secrets=no."

echo "5/8 Building & digest-pinning Distroless order-api, netprobe, and quarantine-controller images..."
order_tag="localhost:${registry_port}/aegis/order-api:ci"
probe_tag="localhost:${registry_port}/aegis/netprobe:ci"
qctrl_tag="localhost:${registry_port}/aegis/quarantine-controller:ci"

docker build --tag "$order_tag" --file "$root/apps/order-api/Dockerfile" "$root" >/dev/null
docker push "$order_tag" >/dev/null
order_digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$order_tag")"

docker build --tag "$probe_tag" --file "$root/apps/netprobe/Dockerfile" "$root" >/dev/null
docker push "$probe_tag" >/dev/null
probe_digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$probe_tag")"

docker build --tag "$qctrl_tag" --file "$root/apps/quarantine-controller/Dockerfile" "$root" >/dev/null
docker push "$qctrl_tag" >/dev/null
qctrl_digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$qctrl_tag")"

echo "Pinned order-api:             ${order_digest_ref}"
echo "Pinned netprobe:              ${probe_digest_ref}"
echo "Pinned quarantine-controller: ${qctrl_digest_ref}"

for _ in $(seq 1 15); do
  if kubectl -n aegis-system get configmap kube-root-ca.crt >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

webhook_hmac_key="$(openssl rand -hex 32)"
kubectl -n aegis-system delete secret quarantine-webhook-hmac --ignore-not-found >/dev/null
kubectl -n aegis-system create secret generic quarantine-webhook-hmac \
  --from-literal=key="${webhook_hmac_key}" >/dev/null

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
---
apiVersion: v1
kind: Pod
metadata:
  name: quarantine-controller
  namespace: aegis-system
  labels:
    app.kubernetes.io/name: quarantine-controller
    security.aegis.io/traffic: active
spec:
  serviceAccountName: quarantine-controller
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: quarantine-controller
      image: ${qctrl_digest_ref}
      args:
        - "-addr=:8095"
        - "-hmac-key-dir=/var/run/aegis/hmac"
        - "-hmac-key-file=key"
        - "-sa-dir=/var/run/aegis/sa"
        - "-sa-ca-file=ca.crt"
        - "-sa-jwt-file=jwt"
        - "-forensic-spool-dir=/var/spool/aegis-forensics"
        - "-workload-role-arn=arn:aws:iam::111111111111:role/aegis-workload-node-role"
      ports:
        - containerPort: 8095
          protocol: TCP
      readinessProbe:
        exec:
          command: ["/app/quarantine-controller", "-healthcheck", "-healthcheck-port=8095"]
        initialDelaySeconds: 1
        periodSeconds: 2
      volumeMounts:
        - name: kube-api-access
          mountPath: /var/run/aegis/sa
          readOnly: true
        - name: webhook-hmac
          mountPath: /var/run/aegis/hmac
          readOnly: true
        - name: forensic-spool
          mountPath: /var/spool/aegis-forensics
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
  volumes:
    - name: kube-api-access
      projected:
        defaultMode: 292
        sources:
          - serviceAccountToken:
              path: jwt
              expirationSeconds: 3600
          - configMap:
              name: kube-root-ca.crt
              items:
                - key: ca.crt
                  path: ca.crt
    - name: webhook-hmac
      secret:
        secretName: quarantine-webhook-hmac
        defaultMode: 292
    - name: forensic-spool
      emptyDir:
        sizeLimit: 16Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: falco-forwarder
  namespace: aegis-system
  labels:
    app.kubernetes.io/name: falco-forwarder
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: netprobe
      image: ${probe_digest_ref}
      volumeMounts:
        - name: webhook-hmac
          mountPath: /var/run/aegis/hmac
          readOnly: true
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
  volumes:
    - name: webhook-hmac
      secret:
        secretName: quarantine-webhook-hmac
        defaultMode: 292
EOF

kubectl apply -f "${work_dir}/workloads.yaml"
kubectl -n aegis wait --for=condition=Ready \
  pod/order-api-a pod/order-api-b pod/gateway-client pod/rogue-lateral-pod \
  --timeout=120s
kubectl -n aegis-system wait --for=condition=Ready \
  pod/quarantine-controller pod/falco-forwarder \
  --timeout=120s

pod_a_ip="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.podIP}')"
pod_b_ip="$(kubectl -n aegis get pod order-api-b -o jsonpath='{.status.podIP}')"
pod_a_uid="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.metadata.uid}')"

echo "6/8 Verifying Cilium L7 HTTP allow/deny, lateral default-deny, and Cloud IMDS 169.254.169.254 block..."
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

echo "7/8 Verifying Go quarantine-controller HMAC guard, kube-system DoS block, and live Falco webhook isolation..."
qctrl_url="http://quarantine-controller.aegis-system.svc.cluster.local:8095"
ctrl_ready="false"
for _ in $(seq 1 20); do
  if kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
    -method GET \
    -url "${qctrl_url}/readyz" \
    -expect-status 200 \
    -timeout 3s >/dev/null 2>&1; then
    ctrl_ready="true"
    break
  fi
  sleep 1
done
if [[ "$ctrl_ready" != "true" ]]; then
  kubectl -n aegis-system logs quarantine-controller || true
  echo "::error::falco-forwarder failed to reach quarantine-controller /readyz." >&2
  exit 1
fi

# Negative Control A: Unsigned / forged Falco webhook must be rejected with HTTP 401 Unauthorized.
kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
  -method POST \
  -url "${qctrl_url}/v1/alerts/falco" \
  -body '{"uuid":"forged-001","rule":"Aegis Terminal Shell in Distroless Container","priority":"CRITICAL","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-a"}}' \
  -expect-status 401 \
  -timeout 3s

# Negative Control B: Signed Falco alert targeting kube-system must downgrade to ESCALATE_ONLY (0 self-DoS).
kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
  -method POST \
  -url "${qctrl_url}/v1/alerts/falco" \
  -body '{"uuid":"kubesys-dos-001","rule":"Aegis Host Kernel or Runtime Socket Escape Attempt","priority":"CRITICAL","output":"Escape attempt by ops@example.com","output_fields":{"k8s.ns.name":"kube-system","k8s.pod.name":"coredns"}}' \
  -hmac-key-dir /var/run/aegis/hmac \
  -hmac-key-file key \
  -expect-status 200 \
  -expect-body-contains '"action":"ESCALATE_ONLY"' \
  -timeout 5s

# Live Quarantine E2E: Signed Critical Falco alert triggers in-cluster Go quarantine-controller PATCH & WORM archival.
if ! kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
  -method POST \
  -url "${qctrl_url}/v1/alerts/falco" \
  -body '{"uuid":"live-breach-001","rule":"Aegis Terminal Shell in Distroless Container","priority":"CRITICAL","output":"Terminal shell spawned in order-api-a by ops@example.com using AKIAIOSFODNN7EXAMPLE","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-a"}}' \
  -hmac-key-dir /var/run/aegis/hmac \
  -hmac-key-file key \
  -expect-status 200 \
  -expect-body-contains '"action":"QUARANTINE"' \
  -timeout 5s; then
  kubectl -n aegis-system logs quarantine-controller || true
  exit 1
fi

# Idempotency Control: Re-delivering alert for already-isolated Pod returns SKIP_ALREADY_ISOLATED.
kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
  -method POST \
  -url "${qctrl_url}/v1/alerts/falco" \
  -body '{"uuid":"live-breach-dup-002","rule":"Aegis Terminal Shell in Distroless Container","priority":"CRITICAL","output_fields":{"k8s.ns.name":"aegis","k8s.pod.name":"order-api-a"}}' \
  -hmac-key-dir /var/run/aegis/hmac \
  -hmac-key-file key \
  -expect-status 200 \
  -expect-body-contains '"action":"SKIP_ALREADY_ISOLATED"' \
  -timeout 5s

# Verify OpenMetrics exposition on quarantine-controller records QUARANTINE and ESCALATE_ONLY decisions.
kubectl -n aegis-system exec falco-forwarder -- /app/netprobe \
  -method GET \
  -url "${qctrl_url}/metrics" \
  -expect-status 200 \
  -expect-body-contains 'aegis_quarantine_controller_alerts_total{action="QUARANTINE",mitre_technique="T1059"} 1' \
  -timeout 3s

echo "8/8 Verifying live EndpointSlice drain, Cilium eBPF isolation, WORM annotation, and No-Kill pod survival..."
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

# No-Kill forensic preservation assertion: order-api-a must remain Running with identical UID, 0 restarts, and WORM key annotation.
post_phase="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.phase}')"
post_uid="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.metadata.uid}')"
post_restarts="$(kubectl -n aegis get pod order-api-a -o jsonpath='{.status.containerStatuses[0].restartCount}')"
worm_key="$(kubectl -n aegis get pod order-api-a -o go-template='{{index .metadata.annotations "security.aegis.io/forensic-worm-key"}}')"

if [[ "$post_phase" != "Running" || "$post_uid" != "$pod_a_uid" || "$post_restarts" != "0" || -z "$worm_key" ]]; then
  echo "::error::No-Kill or WORM forensic invariant violated on quarantined order-api-a! phase=${post_phase} uid=${post_uid} (expected ${pod_a_uid}) restarts=${post_restarts} worm_key=${worm_key}" >&2
  exit 1
fi

# Live Gateway API Canary Auto-Rollback (90/10 -> 100/0) on Multi-Window 14.4x SLO Fast Burn:
live_route_json="$(kubectl -n aegis get httproute order-api-canary -o json)"
rollback_eval="$(jq -n --argjson route "$live_route_json" '{
  policy: {target_availability: 0.999, fast_burn_threshold: 14.4, max_heartbeat_age_seconds: 90},
  telemetry: {
    window_5m_total: 5000,
    window_5m_errors: 95,
    window_1h_total: 60000,
    window_1h_errors: 1020,
    heartbeat_present: true,
    last_heartbeat_unix: 1798400000,
    evaluated_at_unix: 1798400015
  },
  httproute: $route
}' | go run "$root/cmd/canary-guard" -mode=evaluate)"

rb_verdict="$(jq -r '.decision.verdict' <<<"$rollback_eval")"
rb_patch="$(jq -c '.rollback_patch' <<<"$rollback_eval")"
if [[ "$rb_verdict" != "ROLLBACK_TO_STABLE" || -z "$rb_patch" || "$rb_patch" == "null" ]]; then
  echo "::error::canary-guard failed to emit live HTTPRoute rollback patch: ${rollback_eval}" >&2
  exit 1
fi

kubectl -n aegis patch httproute order-api-canary --type=merge --patch "$rb_patch" >/dev/null
stable_w="$(kubectl -n aegis get httproute order-api-canary -o jsonpath='{.spec.rules[0].backendRefs[0].weight}')"
canary_w="$(kubectl -n aegis get httproute order-api-canary -o jsonpath='{.spec.rules[0].backendRefs[1].weight}')"
canary_state="$(kubectl -n aegis get httproute order-api-canary -o go-template='{{index .metadata.annotations "security.aegis.io/canary-state"}}')"

if [[ "$stable_w" != "100" || "$canary_w" != "0" || "$canary_state" != "rolled-back" ]]; then
  echo "::error::Live Gateway API HTTPRoute auto-rollback failed! stable=${stable_w} canary=${canary_w} state=${canary_state}" >&2
  exit 1
fi
echo "Verified live Gateway API HTTPRoute auto-rollback: 90/10 -> ${stable_w}/${canary_w} (${canary_state})."

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Cilium eBPF & L7 Zero-Trust + Gateway Canary Rollback + Go Auto-Quarantine Verification"
    echo "- **Cluster**: Kubernetes \`v1.32.2\` (\`disableDefaultCNI: true\`) + **Cilium \`v${cilium_version}\`** + **Gateway API \`v1.2.1\`**"
    echo "- **Native Admission & RBAC**: CEL \`ValidatingAdmissionPolicy\` + PSA \`restricted\` + Least-Privilege RBAC (\`get/patch=yes\`, \`delete=no\`, \`kube-system=no\`, \`secrets=no\`)"
    echo "- **Gateway API Canary & Auto-Rollback**: \`TLSv1.3\` \`Same\`-namespace \`Gateway\` + \`90/10\` \`HTTPRoute\` audited & auto-rolled back to **\`100/0\`** (\`${canary_state}\`) on \`14.4x\` Multi-Window SLO burn"
    echo "- **L7 HTTP & IMDS Containment**: \`GET /healthz\` (\`200\`) & \`POST /v1/orders\` (\`201\`) allowed; \`DELETE /admin/wipe\` blocked with **\`403 Forbidden\`**; Cloud IMDS \`169.254.169.254/32\` dropped"
    echo "- **Go Auto-Quarantine Controller**: Forged webhook rejected (\`401\`); \`kube-system\` DoS blocked (\`ESCALATE_ONLY\`); signed Critical Falco alert triggered live Pod PATCH & PII-scrubbed WORM record (\`${worm_key}\`)"
    echo "- **No-Kill Quarantine (\`order-api-a\`)**: Drained from \`EndpointSlice\` (traffic served by \`order-api-b\`), direct Pod IP \`${pod_a_ip}\` severed, process kept **\`Running\`** (\`UID=${post_uid}\`, \`restarts=0\`) for volatile forensics"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "Cilium Zero-Trust L7, IMDS block, and Go quarantine-controller live No-Kill verification passed."
