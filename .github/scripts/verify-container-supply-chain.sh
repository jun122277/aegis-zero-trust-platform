#!/usr/bin/env bash
set -Eeuo pipefail

run_tag="${GITHUB_SHA:-local}"
registry_addr="127.0.0.1:5000"
image_tag="${registry_addr}/aegis/order-api:${run_tag}"
unsigned_tag="${registry_addr}/aegis/unsigned-probe:${run_tag}"
sbom_output_path="${SBOM_OUTPUT_PATH:-${RUNNER_TEMP:-/tmp}/order-api.spdx.json}"
work_dir="$(mktemp -d)"
key_dir="$(mktemp -d)"

cleanup() {
  docker rm --force aegis-order-api-smoke >/dev/null 2>&1 || true
  docker rm --force aegis-oci-registry >/dev/null 2>&1 || true
  rm -rf "$work_dir" "$key_dir"
}
trap cleanup EXIT

chmod 755 "$work_dir"

echo "1/6 Starting ephemeral loopback OCI registry (${registry_addr})..."
docker rm --force aegis-oci-registry >/dev/null 2>&1 || true
docker run --detach --name aegis-oci-registry \
  --publish "${registry_addr}:5000" \
  mirror.gcr.io/library/registry:2 >/dev/null

for _ in $(seq 1 30); do
  if curl -fsS "http://${registry_addr}/v2/" >/dev/null; then
    break
  fi
  sleep 1
done
curl -fsS "http://${registry_addr}/v2/" >/dev/null

echo "2/6 Building Distroless order-api image & pinning immutable @sha256 digest..."
docker build --tag "$image_tag" --file apps/order-api/Dockerfile .
docker push "$image_tag" >/dev/null

immutable_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$image_tag")"
if [[ ! "$immutable_ref" =~ ^127\.0\.0\.1:5000/aegis/order-api@sha256:[a-f0-9]{64}$ ]]; then
  echo "::error::Failed to resolve digest-pinned image reference: '${immutable_ref}'" >&2
  exit 1
fi
echo "Pinned immutable image reference: ${immutable_ref}"

echo "3/6 Verifying CKS restricted runtime hardening (non-root 65532, no shell, read-only rootfs, cap-drop ALL)..."
cfg_user="$(docker inspect --format='{{.Config.User}}' "$immutable_ref")"
if [[ "$cfg_user" != "65532:65532" ]]; then
  echo "::error::Expected numeric non-root USER 65532:65532, got '${cfg_user}'" >&2
  exit 1
fi

set +e
docker run --rm --entrypoint /bin/sh "$immutable_ref" -c "id" >/dev/null 2>&1
shell_exit=$?
set -e
if [[ "$shell_exit" -eq 0 ]]; then
  echo "::error::Distroless runtime image unexpectedly contains an executable /bin/sh shell!" >&2
  exit 1
fi

docker run --detach --name aegis-order-api-smoke \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --publish 127.0.0.1:18080:8080 \
  "$immutable_ref" >/dev/null

healthy="false"
for _ in $(seq 1 20); do
  if docker exec aegis-order-api-smoke /app/order-api -healthcheck -healthcheck-port=8080 >/dev/null 2>&1; then
    healthy="true"
    break
  fi
  sleep 1
done
if [[ "$healthy" != "true" ]]; then
  docker logs aegis-order-api-smoke >&2 || true
  echo "::error::order-api failed Distroless -healthcheck probe under --read-only --cap-drop=ALL" >&2
  exit 1
fi

order_resp="$(curl -fsS -X POST http://127.0.0.1:18080/v1/orders \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: ci-smoke-0001' \
  -d '{"customer_id":"cust_ci_smoke","sku":"aegis_guard","quantity":1,"unit_price_cents":2500,"currency":"USD","payment_token":"tok_ci_smoke_secret_123"}')"
if ! jq -e '.id | startswith("ord_")' <<<"$order_resp" >/dev/null; then
  echo "::error::Unexpected POST /v1/orders response from hardened container: ${order_resp}" >&2
  exit 1
fi

metrics_resp="$(curl -fsS http://127.0.0.1:18080/metrics)"
if ! grep -Fq 'aegis_order_api_orders_created_total 1' <<<"$metrics_resp"; then
  echo "::error::OpenMetrics endpoint did not record smoke-test order creation" >&2
  exit 1
fi
docker rm --force aegis-order-api-smoke >/dev/null

echo "4/6 Scanning container image archive for HIGH/CRITICAL CVEs & generating SPDX-JSON SBOM (no Docker socket mount)..."
docker save "$image_tag" -o "${work_dir}/order-api.tar"
chmod 644 "${work_dir}/order-api.tar"

docker run --rm \
  -v "${work_dir}:/work" \
  ghcr.io/aquasecurity/trivy:0.77.0 \
  image --input /work/order-api.tar \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  --exit-code 1

docker run --rm \
  -v "${work_dir}:/work" \
  ghcr.io/aquasecurity/trivy:0.77.0 \
  image --input /work/order-api.tar \
  --format spdx-json \
  --output /work/order-api.spdx.json

mkdir -p "$(dirname "$sbom_output_path")"
cp "${work_dir}/order-api.spdx.json" "$sbom_output_path"

echo "5/6 Signing immutable digest & attaching SPDX SBOM attestation with Sigstore Cosign..."
mkdir -p "${key_dir}/trusted" "${key_dir}/rogue"
(cd "${key_dir}/trusted" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1)
(cd "${key_dir}/rogue" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1)

COSIGN_PASSWORD="" cosign sign \
  --yes \
  --allow-http-registry \
  --tlog-upload=false \
  --key "${key_dir}/trusted/cosign.key" \
  "$immutable_ref"

COSIGN_PASSWORD="" cosign attest \
  --yes \
  --allow-http-registry \
  --tlog-upload=false \
  --key "${key_dir}/trusted/cosign.key" \
  --type spdxjson \
  --predicate "$sbom_output_path" \
  "$immutable_ref"

echo "6/6 Verifying Cosign signature, attested SPDX SBOM policy (Go supplychain-guard), and negative controls..."
cosign verify \
  --allow-http-registry \
  --insecure-ignore-tlog=true \
  --key "${key_dir}/trusted/cosign.pub" \
  "$immutable_ref" >/dev/null

verified_dsse="$(cosign verify-attestation \
  --allow-http-registry \
  --insecure-ignore-tlog=true \
  --type spdxjson \
  --key "${key_dir}/trusted/cosign.pub" \
  "$immutable_ref")"

guard_report="$(jq -er 'select(.payload != null) | .payload | @base64d | fromjson | .predicate' <<<"$verified_dsse" \
  | go run ./cmd/supplychain-guard \
      -image "$immutable_ref" \
      -allowed-registries "$registry_addr" \
      -require-component "order-api")"
echo "Verified SPDX attestation policy report: ${guard_report}"

# Negative control 1: mutable :latest image tag must be rejected by supplychain-guard.
set +e
go run ./cmd/supplychain-guard \
  -image "${registry_addr}/aegis/order-api:latest" \
  -allowed-registries "$registry_addr" <"$sbom_output_path" >/dev/null 2>&1
latest_status=$?
set -e
if [[ "$latest_status" -eq 0 ]]; then
  echo "::error::Negative control failed: supplychain-guard unexpectedly accepted mutable :latest reference" >&2
  exit 1
fi

# Negative control 2: signature verification with an untrusted public key must fail.
set +e
cosign verify \
  --allow-http-registry \
  --insecure-ignore-tlog=true \
  --key "${key_dir}/rogue/cosign.pub" \
  "$immutable_ref" >/dev/null 2>&1
rogue_status=$?
set -e
if [[ "$rogue_status" -eq 0 ]]; then
  echo "::error::Negative control failed: cosign verify unexpectedly trusted rogue key" >&2
  exit 1
fi

# Negative control 3: unsigned image digest must fail cosign verify.
mkdir -p "${work_dir}/unsigned"
cp go.mod "${work_dir}/unsigned/go.mod"
cat >"${work_dir}/unsigned/Dockerfile" <<'EOF'
FROM scratch
COPY go.mod /go.mod
EOF
docker build --tag "$unsigned_tag" "${work_dir}/unsigned" >/dev/null
docker push "$unsigned_tag" >/dev/null
unsigned_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$unsigned_tag")"

set +e
cosign verify \
  --allow-http-registry \
  --insecure-ignore-tlog=true \
  --key "${key_dir}/trusted/cosign.pub" \
  "$unsigned_ref" >/dev/null 2>&1
unsigned_status=$?
set -e
if [[ "$unsigned_status" -eq 0 ]]; then
  echo "::error::Negative control failed: cosign verify unexpectedly passed an unsigned image digest" >&2
  exit 1
fi

spdx_ver="$(jq -r '.spdx_version' <<<"$guard_report")"
pkg_count="$(jq -r '.total_packages' <<<"$guard_report")"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Container Supply-Chain & CKS Runtime Verification"
    echo "- **Digest-Pinned Image**: \`${immutable_ref}\`"
    echo "- **CKS Runtime Smoke Test**: Passed (\`UID 65532:65532\`, \`/bin/sh\` absent, \`--read-only --cap-drop=ALL --security-opt=no-new-privileges\`)"
    echo "- **Trivy Container CVE Gate**: \`0\` fixable HIGH/CRITICAL vulnerabilities"
    echo "- **Cosign Attested SBOM (\`${spdx_ver}\`)**: Verified \`${pkg_count}\` packages via \`supplychain-guard\` (0 shells/downloaders/package managers)"
    echo "- **Negative Controls**: Mutable \`:latest\` rejected, rogue signer key rejected, unsigned digest rejected"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "Container supply-chain verification succeeded for ${immutable_ref}."
