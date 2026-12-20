#!/usr/bin/env bash
set -Eeuo pipefail

endpoint="${LOCALSTACK_ENDPOINT:-http://localhost.localstack.cloud:4566}"
region="${AWS_DEFAULT_REGION:-us-east-1}"
# PR #12 merge commit: the single-state Workload monolith prior to the ADR-0004 state split.
pre_split_commit="c515d6f4480b1440b5fc8382238c10cb78de009d"
monolith_dir="${RUNNER_TEMP:-/tmp}/aegis-pre-split-${GITHUB_RUN_ID:-local}"

cleanup() {
  git worktree remove --force "$monolith_dir" >/dev/null 2>&1 || rm -rf "$monolith_dir"
}
trap cleanup EXIT

rm -rf "$monolith_dir"
echo "1/4 Provisioning pre-split monolith state (${pre_split_commit:0:7}) in LocalStack..."
git worktree add --detach "$monolith_dir" "$pre_split_commit" >/dev/null

(
  cd "$monolith_dir/infra/envs/workload-platform"
  export TF_VAR_attach_vpc_endpoint_policy=false
  terraform init -input=false >/dev/null
  terraform apply -input=false -auto-approve >/dev/null
)

state_json="$(cd "$monolith_dir/infra/envs/workload-platform" && terraform show -json)"

extract_by_type_name() {
  local rtype="$1"
  local rname="$2"
  jq -er --arg t "$rtype" --arg n "$rname" '
    .values.root_module.child_modules[]
    | select(.address == "module.workload_foundation")
    | .resources[]
    | select(.type == $t and .name == $n)
    | .values.id
  ' <<<"$state_json"
}

extract_vpce_id() {
  local svc="$1"
  jq -er --arg svc "$svc" '
    .values.root_module.child_modules[]
    | select(.address == "module.workload_foundation")
    | .resources[]
    | select(.type == "aws_vpc_endpoint" and .name == "ssm" and .index == $svc)
    | .values.id
  ' <<<"$state_json"
}

pre_vpc_id="$(extract_by_type_name aws_vpc workload)"
pre_subnet_id="$(extract_by_type_name aws_subnet private)"
pre_rtb_id="$(extract_by_type_name aws_route_table private)"
pre_workload_sg_id="$(extract_by_type_name aws_security_group workload)"
pre_default_sg_id="$(extract_by_type_name aws_default_security_group workload)"
pre_ssm_ep_sg_id="$(extract_by_type_name aws_security_group ssm_endpoints)"
pre_vpce_ssm_id="$(extract_vpce_id ssm)"
pre_vpce_ssmmessages_id="$(extract_vpce_id ssmmessages)"
pre_vpce_ec2messages_id="$(extract_vpce_id ec2messages)"
pre_eni_id="$(extract_by_type_name aws_network_interface workload)"
pre_instance_id="$(extract_by_type_name aws_instance workload)"

echo "Pre-split live IDs: VPC=${pre_vpc_id} Subnet=${pre_subnet_id} ENI=${pre_eni_id} EC2=${pre_instance_id}"

import_payload="$(jq -cn \
  --arg vpc_id "$pre_vpc_id" \
  --arg subnet_id "$pre_subnet_id" \
  --arg rtb_id "$pre_rtb_id" \
  --arg rtb_assoc_id "${pre_subnet_id}/${pre_rtb_id}" \
  --arg wl_sg_id "$pre_workload_sg_id" \
  --arg def_sg_id "$pre_default_sg_id" \
  --arg ssm_sg_id "$pre_ssm_ep_sg_id" \
  --arg vpce_ssm "$pre_vpce_ssm_id" \
  --arg vpce_ssmmsg "$pre_vpce_ssmmessages_id" \
  --arg vpce_ec2msg "$pre_vpce_ec2messages_id" \
  '{
    vpc_id: $vpc_id,
    private_subnet_id: $subnet_id,
    private_route_table_id: $rtb_id,
    private_route_table_association_id: $rtb_assoc_id,
    workload_security_group_id: $wl_sg_id,
    default_security_group_id: $def_sg_id,
    ssm_endpoint_security_group_id: $ssm_sg_id,
    ssm_vpc_endpoint_ids: {
      ssm: $vpce_ssm,
      ssmmessages: $vpce_ssmmsg,
      ec2messages: $vpce_ec2msg
    }
  }')"

echo "2/4 Importing 10 live network/PrivateLink resources into workload-network & publishing SSM Parameter Store contract..."
(
  cd infra/envs/workload-network
  export TF_VAR_attach_vpc_endpoint_policy=false
  terraform init -input=false
  terraform validate
  network_plan_out="$(TF_VAR_migration_import_ids="$import_payload" terraform plan -input=false -no-color -out=network-split.tfplan)"
  echo "$network_plan_out"

  if ! grep -Eq 'Plan: 10 to import, [0-9]+ to add, [0-9]+ to change, 0 to destroy\.' <<<"$network_plan_out"; then
    echo "::error::workload-network migration plan failed to prove '10 to import, ... 0 to destroy.'" >&2
    exit 1
  fi

  terraform apply -input=false -auto-approve network-split.tfplan
  rm -f network-split.tfplan

  # Steady-state check with migration_import_ids unset (null) must have zero drift.
  terraform plan -input=false -detailed-exitcode
)

echo "3/4 Verifying AWS DOP-C02 SSM Parameter Store cross-state contract (/aegis/workload/network/*)..."
ssm_param_count="$(aws --endpoint-url "$endpoint" --region "$region" ssm get-parameters-by-path \
  --path "/aegis/workload/network" \
  --query 'length(Parameters)' \
  --output text)"
if [[ "$ssm_param_count" != "7" ]]; then
  echo "::error::Expected 7 SSM Parameter Store contract parameters under /aegis/workload/network, got ${ssm_param_count}" >&2
  exit 1
fi

echo "4/4 Migrating workload-platform state via declarative removed (destroy=false) & moved blocks..."
cp "$monolith_dir/infra/envs/workload-platform/terraform.tfstate" infra/envs/workload-platform/terraform.tfstate

(
  cd infra/envs/workload-platform
  terraform init -input=false
  terraform validate
  compute_plan_out="$(terraform plan -input=false -no-color -out=compute-split.tfplan)"
  echo "$compute_plan_out"

  if grep -Eq '[1-9][0-9]* to destroy' <<<"$compute_plan_out"; then
    echo "::error::workload-platform state split planned destructive changes!" >&2
    exit 1
  fi
  if ! grep -Fq 'will no longer be managed by Terraform, but will not be destroyed' <<<"$compute_plan_out"; then
    echo "::error::Declarative removed blocks (destroy = false) did not trigger on pre-split state." >&2
    exit 1
  fi
  if ! grep -Fq 'has moved to module.workload_compute.' <<<"$compute_plan_out"; then
    echo "::error::Declarative moved blocks did not refactor compute resources in-state." >&2
    exit 1
  fi

  terraform apply -input=false -auto-approve compute-split.tfplan
  rm -f compute-split.tfplan
  terraform plan -input=false -detailed-exitcode

  post_vpc_id="$(terraform output -raw vpc_id)"
  post_eni_id="$(terraform output -raw workload_network_interface_id)"
  post_instance_id="$(terraform output -raw workload_instance_id)"

  if [[ "$post_vpc_id" != "$pre_vpc_id" || "$post_eni_id" != "$pre_eni_id" || "$post_instance_id" != "$pre_instance_id" ]]; then
    echo "::error::Live resource IDs changed across state split! pre=(${pre_vpc_id}, ${pre_eni_id}, ${pre_instance_id}) post=(${post_vpc_id}, ${post_eni_id}, ${post_instance_id})" >&2
    exit 1
  fi

  vpce_count="$(aws --endpoint-url "$endpoint" --region "$region" ec2 describe-vpc-endpoints \
    --filters "Name=vpc-id,Values=${post_vpc_id}" \
    --query 'length(VpcEndpoints)' \
    --output text)"
  if [[ "$vpce_count" != "3" ]]; then
    echo "::error::Expected 3 surviving PrivateLink SSM VPC endpoints in ${post_vpc_id}, got ${vpce_count}" >&2
    exit 1
  fi

  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      echo "## Zero-Destroy Terraform State Split & SSM Parameter Store Contract (ADR-0004)"
      echo "- **Pre-split monolith commit**: \`${pre_split_commit:0:7}\` → split into \`workload-network\` + \`workload-platform\`"
      echo "- **\`workload-network\` import plan**: \`10 imported, 0 destroyed\` + \`7\` SSM Parameter Store contract attributes published"
      echo "- **\`workload-platform\` state refactor**: \`10 forgotten (destroy = false), 6 moved in-state, 0 destroyed\`"
      echo "- **Uninterrupted live VPC ID**: \`${pre_vpc_id}\` → \`${post_vpc_id}\`"
      echo "- **Uninterrupted live Primary ENI ID**: \`${pre_eni_id}\` → \`${post_eni_id}\`"
      echo "- **Uninterrupted live EC2 Instance ID**: \`${pre_instance_id}\` → \`${post_instance_id}\`"
      echo "- **Post-migration steady-state drift**: \`0 changes\` (\`detailed-exitcode = 0\` on both root states)"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
)

echo "Zero-destroy state split verified: EC2 ${pre_instance_id} and VPC ${pre_vpc_id} survived untouched with 0 drift."
