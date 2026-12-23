#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
admission_dir="$root/deploy/kubernetes/admission"
tmpdir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"

kubectl apply -f "$admission_dir/namespace.yaml"
kubectl apply -f "$admission_dir/policy.yaml"

for attempt in $(seq 1 30); do
  generation="$(kubectl get validatingadmissionpolicy aegis-restricted-workloads -o jsonpath='{.status.observedGeneration}:{.metadata.generation}' 2>/dev/null || true)"
  observed_generation="${generation%%:*}"
  metadata_generation="${generation##*:}"
  if [[ "$observed_generation" =~ ^[0-9]+$ && "$observed_generation" == "$metadata_generation" ]]; then
    break
  fi
  if [[ "$attempt" == 30 ]]; then
    kubectl describe validatingadmissionpolicy aegis-restricted-workloads
    echo "::error::ValidatingAdmissionPolicy was not reconciled by the API server."
    exit 1
  fi
  sleep 1
done

kubectl create --dry-run=server -f "$admission_dir/fixtures/allowed-pod.yaml" >/dev/null
echo "Allowed digest-pinned restricted Pod was admitted."

for fixture in \
  reject-mutable-image \
  reject-privileged \
  reject-hostpath \
  reject-root \
  reject-host-network \
  reject-privilege-escalation \
  reject-added-capability \
  reject-unconfined-seccomp; do
  if kubectl create --dry-run=server -f "$admission_dir/fixtures/$fixture.yaml" >"$tmpdir/$fixture.out" 2>&1; then
    echo "::error::Admission unexpectedly accepted $fixture."
    exit 1
  fi
  if ! grep -Eq "aegis-restricted-workloads|violates PodSecurity" "$tmpdir/$fixture.out"; then
    cat "$tmpdir/$fixture.out"
    echo "::error::The expected CEL admission policy did not reject $fixture."
    exit 1
  fi
  echo "Correctly rejected $fixture."
done
