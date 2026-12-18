#!/usr/bin/env bash
set -Eeuo pipefail

endpoint="${LOCALSTACK_ENDPOINT:-http://localhost.localstack.cloud:4566}"
region="us-east-1"
run_suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
member_profile="scp-member-root"
probe_user="aegis-scp-probe"
allowed_bucket="aegis-scp-allowed-${run_suffix}"
denied_bucket="aegis-scp-denied-${run_suffix}"

aws_local() {
  aws --endpoint-url "$endpoint" "$@"
}

echo "Creating an Organizations sandbox and member account in LocalStack..."
aws_local --region "$region" organizations create-organization --feature-set ALL >/dev/null
root_id="$(aws_local --region "$region" organizations list-roots --query 'Roots[0].Id' --output text)"
aws_local --region "$region" organizations enable-policy-type \
  --root-id "$root_id" --policy-type SERVICE_CONTROL_POLICY >/dev/null

account_email="aegis-localstack-${run_suffix}@example.com"
request_id="$(aws_local --region "$region" organizations create-account \
  --email "$account_email" --account-name "Aegis SCP CI ${run_suffix}" \
  --query 'CreateAccountStatus.Id' --output text)"

member_account_id=""
for attempt in $(seq 1 30); do
  account_status="$(aws_local --region "$region" organizations describe-create-account-status \
    --create-account-request-id "$request_id" --query 'CreateAccountStatus.State' --output text)"
  if [[ "$account_status" == "SUCCEEDED" ]]; then
    member_account_id="$(aws_local --region "$region" organizations describe-create-account-status \
      --create-account-request-id "$request_id" --query 'CreateAccountStatus.AccountId' --output text)"
    break
  fi
  if [[ "$account_status" == "FAILED" ]]; then
    aws_local --region "$region" organizations describe-create-account-status \
      --create-account-request-id "$request_id" --query 'CreateAccountStatus.FailureReason' --output text >&2
    exit 1
  fi
  sleep 1
done

if [[ ! "$member_account_id" =~ ^[0-9]{12}$ ]]; then
  echo "Organizations did not provision a 12-digit member account ID (status: ${account_status:-unknown})." >&2
  exit 1
fi

credentials_file="${RUNNER_TEMP:-/tmp}/aegis-aws-credentials"
config_file="${RUNNER_TEMP:-/tmp}/aegis-aws-config"
cat >"$credentials_file" <<EOF
[default]
aws_access_key_id = 111111111111
aws_secret_access_key = test

[sec-account]
aws_access_key_id = 222222222222
aws_secret_access_key = test

[${member_profile}]
aws_access_key_id = ${member_account_id}
aws_secret_access_key = test
EOF
cat >"$config_file" <<EOF
[default]
region = ${region}
output = json

[profile sec-account]
region = ${region}
output = json

[profile ${member_profile}]
region = ${region}
output = json
EOF
chmod 600 "$credentials_file" "$config_file"
export AWS_SHARED_CREDENTIALS_FILE="$credentials_file"
export AWS_CONFIG_FILE="$config_file"

echo "Preparing an IAM principal with an explicit S3 CreateBucket allow before attaching the SCP..."
member_aws=(aws --profile "$member_profile" --endpoint-url "$endpoint" --region "$region")
probe_user_arn="$("${member_aws[@]}" iam create-user --user-name "$probe_user" --query 'User.Arn' --output text)"
allow_policy="${RUNNER_TEMP:-/tmp}/aegis-scp-probe-policy.json"
cat >"$allow_policy" <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:CreateBucket", "s3:DeleteBucket"],
    "Resource": "*"
  }]
}
EOF
"${member_aws[@]}" iam put-user-policy --user-name "$probe_user" \
  --policy-name AllowS3CreateBucketForSCPProbe --policy-document "file://${allow_policy}" >/dev/null
probe_key="$("${member_aws[@]}" iam create-access-key --user-name "$probe_user" --output json)"
probe_access_key="$(jq -r '.AccessKey.AccessKeyId' <<<"$probe_key")"
probe_secret_key="$(jq -r '.AccessKey.SecretAccessKey' <<<"$probe_key")"
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  echo "::add-mask::${probe_access_key}"
  echo "::add-mask::${probe_secret_key}"
fi
unset probe_key

echo "Applying the repository SCP to member account ${member_account_id}..."
(
  cd infra/envs/org-governance
  terraform init -input=false
  terraform validate
  terraform apply -input=false -auto-approve \
    -var='bootstrap_organization=false' \
    -var="organization_target_id=${member_account_id}"
  set +e
  terraform plan -input=false -detailed-exitcode \
    -var='bootstrap_organization=false' \
    -var="organization_target_id=${member_account_id}"
  plan_status=$?
  set -e
  if [[ "$plan_status" -ne 0 ]]; then
    echo "org-governance drift check returned ${plan_status}; expected 0 (no changes)." >&2
    exit 1
  fi
)

echo "Checking the positive control: S3 bucket creation in us-east-1 must succeed..."
AWS_ACCESS_KEY_ID="$probe_access_key" AWS_SECRET_ACCESS_KEY="$probe_secret_key" \
  AWS_DEFAULT_REGION=us-east-1 aws --endpoint-url "$endpoint" s3api create-bucket \
  --bucket "$allowed_bucket" >/dev/null

echo "Checking the negative control: S3 bucket creation in us-west-2 must be denied by the SCP..."
set +e
denial_output="$(AWS_ACCESS_KEY_ID="$probe_access_key" AWS_SECRET_ACCESS_KEY="$probe_secret_key" \
  AWS_DEFAULT_REGION=us-west-2 aws --endpoint-url "$endpoint" s3api create-bucket \
  --bucket "$denied_bucket" \
  --create-bucket-configuration LocationConstraint=us-west-2 2>&1)"
denial_status=$?
set -e
if [[ "$denial_status" -eq 0 ]]; then
  echo "SCP enforcement failed: us-west-2 CreateBucket unexpectedly succeeded." >&2
  exit 1
fi
if ! grep -Eqi 'explicit deny|service control polic|not authorized|accessdenied' <<<"$denial_output"; then
  echo "The disallowed-region request failed for a reason other than a recognizable authorization denial:" >&2
  echo "$denial_output" >&2
  exit 1
fi

echo "Cleaning up the positive-control bucket..."
AWS_ACCESS_KEY_ID="$probe_access_key" AWS_SECRET_ACCESS_KEY="$probe_secret_key" \
  AWS_DEFAULT_REGION=us-east-1 aws --endpoint-url "$endpoint" s3api delete-bucket \
  --bucket "$allowed_bucket" >/dev/null

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "## Organizations SCP Enforcement"
    echo "- LocalStack Student image: \`2026.12.0\` with \`ENFORCE_IAM=1\`"
    echo "- SCP attached to member account: \`${member_account_id}\` (not the management account)"
    echo "- Positive control: \`s3:CreateBucket\` in \`us-east-1\` succeeded"
    echo "- Negative control: \`s3:CreateBucket\` in \`us-west-2\` was denied"
    echo "- org-governance Terraform plan after apply: \`0 changes\`"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "LocalStack SCP enforcement passed for member account ${member_account_id}."
