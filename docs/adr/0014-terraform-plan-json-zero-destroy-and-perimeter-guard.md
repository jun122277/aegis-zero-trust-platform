# ADR-0014: Pure-Go Terraform Plan-JSON (`show -json`) Zero-Destroy, Crown-Jewel WORM, and AWS Data-Perimeter Guard

- **Status:** Accepted
- **Date:** 2027-01-02
- **Technical Domain:** AWS SAP-C02 & DOP-C02 (GitOps `terraform show -json` Policy-as-Code, Zero-Destroy State Refactoring, Closed-VPC Perimeter, 5,120B SCP Quota) / AIP-C01 (Bedrock 4-Plane PrivateLink Separation)

## Context

Static HCL scanners (`trivy config`) inspect unexpanded `.tf` source files before variable interpolation, module composition, and live state diffing. Consequently, static HCL checks cannot detect two high-severity production failure modes:

1. **Silent Stateful Replacement (`["delete", "create"]`) & Out-of-Band Console Drift:** During `import` / `removed` / `moved` state splits (`ADR-0004`) or provider upgrades, grepping human-readable `terraform plan` CLI output is brittle across Terraform versions, while undetected `resource_drift` allows `terraform apply` to overwrite emergency console mitigations blindly.
2. **Computed / Interpolated Perimeter Regressions:** Module variables or dynamic `for_each` maps can accidentally provision an `aws_internet_gateway`, `0.0.0.0/0` security group rule, `http_tokens = "optional"` (IMDSv1), `force_destroy = true` on a WORM S3 bucket, a Control-Plane Bedrock VPC endpoint (`com.amazonaws.<region>.bedrock` / `bedrock-agent`), or an AWS Organizations SCP exceeding the **5,120-byte** hard quota.

## Decision

1. **Evaluate Canonical HashiCorp `terraform show -json` (`format_version: 1.x`) in Pure Go (`internal/tfplan`, `cmd/tfplan-guard`):**
   - `tfplan.EvaluateLifecycle` classifies `resource_changes[].change.actions` and `resource_drift`, enforcing `-require-zero-destroy` (`0` deletes/replacements), unconditional Crown-Jewel destruction blocks (`aws_s3_bucket`, `aws_s3_bucket_object_lock_configuration`, `aws_kms_key`, `aws_organizations_policy`, `aws_vpc`) unless explicit `-break-glass` approval is passed, blast-radius mutation caps, and drift blocking.

2. **Enforce Post-Interpolation (`change.after`) AWS Data-Perimeter & Bedrock 4-Plane Rules:**
   - `tfplan.EvaluatePerimeter` rejects `aws_internet_gateway` / `aws_nat_gateway` / public-IP / `0.0.0.0/0` / `::/0` exposure, mandates IMDSv2 (`http_tokens = "required"`, `hop_limit = 1`), requires S3 Object Lock `COMPLIANCE` (`>= 90` days, `force_destroy = false`) and KMS rotation, blocks Bedrock Control-Plane VPC endpoints while allowing Data-Plane (`bedrock-runtime`, `bedrock-agent-runtime`), and enforces the 5,120-byte SCP limit.

## Consequences

- **Machine-Contract GitOps Safety:** Stateful resource replacements and interpolated perimeter regressions are deterministically blocked (`exit 2`) before `terraform apply` with zero external OPA/Sentinel binary dependencies.
