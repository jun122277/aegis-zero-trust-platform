# LocalStack Student: Organizations SCP enforcement

The CI job uses LocalStack Student to exercise the workload SCP against an Organizations member account. This closes the gap between checking the rendered policy with `terraform test` and verifying its effect on AWS API requests.

## GitHub Actions setup

1. In the LocalStack Console, create a CI Auth Token for the workspace that has the Student AWS license assigned.
2. In the GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret**.
3. Add the secret `LOCALSTACK_AUTH_TOKEN` with the CI Auth Token value. Do not commit the token or put it in workflow YAML.
4. Run the CI workflow again. If the secret is absent, the Terraform/LocalStack job fails with a setup error rather than reporting SCP enforcement as passed.

The workflow pins `localstack/localstack:2026.12.0`, enables `organizations`, and sets `ENFORCE_IAM=1`. LocalStack requires an auth token to activate the licensed service set. Keep the image tag pinned so a future emulator release does not silently change the CI environment.

The workload foundation enables EC2's mock manager for API-level resource testing. CI registers a disposable synthetic AMI with EC2 `RegisterImage`, rather than using a Docker-backed LocalStack AMI. CI does not boot a guest OS or mount the runner's Docker socket into LocalStack. For the PrivateLink SSM interface endpoints, `attach_vpc_endpoint_policy` defaults to `true` in Terraform and is verified at `plan` time by `terraform test`, while the LocalStack zero-drift step sets `TF_VAR_attach_vpc_endpoint_policy=false` because LocalStack `2026.12.0` strips `"Version"` from custom `DescribeVpcEndpoints` policy documents on readback (avoiding an `ignore_changes = [policy]` workaround that would hide drift in AWS). The mock manager can verify the saved VPC, subnet, VPC endpoints, security groups, IAM instance profile, instance, and metadata options; it does not prove guest OS behavior or live PrivateLink packet forwarding. Use an approved, region-specific AMI when deploying to AWS.

## What the CI check does

The script `.github/scripts/verify-scp-enforcement.sh` creates a fresh Organizations instance and member account, enables the SCP policy type, and prepares an IAM user with an identity policy that allows `s3:CreateBucket`. Terraform applies the repository's rendered SCP to that member account. The check then verifies both sides of the guardrail:

- A bucket creation request in `us-east-1` succeeds.
- The same principal's bucket creation request in `us-west-2` is denied by the SCP's approved-region rule.
- The Terraform plan after apply has no changes.

The test uses a member account because AWS Organizations does not enforce SCPs on its management account. LocalStack documents the same exception.

## Scope

This proves the policy wiring and enforcement behavior in LocalStack. It does not prove that every AWS Organizations API or IAM condition has identical behavior in AWS. For production rollout, review the rendered policy and validate it in a dedicated AWS sandbox before attaching it to production accounts.
