# ADR-0004: Zero-destroy Network/Compute state split and SSM Parameter Store loose-coupling contract

- **Status:** Accepted
- **Date:** 2026-12-21
- **Issue:** [#13](https://github.com/jun122277/aegis-zero-trust-platform/issues/13)
- **Technical Domain:** Terraform Professional (Non-Destructive State Lifecycle) / AWS DOP-C02 (Domain 2: Loose-Coupled IaC & Configuration Management)

## Context

[ADR-0002](0002-private-workload-vpc-and-imdsv2.md) and [ADR-0003](0003-privatelink-ssm-admin-and-scoped-egress.md) intentionally assembled the initial Workload VPC, private subnet, security groups, PrivateLink SSM interface endpoints, node IAM role/profile, and IMDSv2-only EC2 instance inside a single Terraform root state (`infra/envs/workload-platform`).

In production operations, keeping VPC/PrivateLink perimeter infrastructure and frequently updated application/compute nodes in one `.tfstate` creates two risks:

1. **Blast-radius and privilege coupling:** Routine compute deployments require write permissions and state locks over foundational VPC and PrivateLink resources.
2. **Cross-state coupling pitfalls:** When teams split states, sharing values via CloudFormation-style `Export`/`Fn::ImportValue` creates hard deletion/modification locks on the producer stack, while Terraform's `terraform_remote_state` requires granting downstream states `s3:GetObject` over the entire raw producer `.tfstate` file (exposing every attribute in state).

At the same time, splitting a live state must not terminate or recreate running compute instances, primary ENIs, or VPC endpoints (`0 to destroy`).

## Decision

1. **Split bounded contexts into two modules and two root states:**
   - `infra/envs/workload-network` (`infra/modules/workload-network`): Manages the VPC, private subnet, route table, closed default security group, workload security group (scoped TCP 443 VPC egress), and the three PrivateLink SSM interface endpoints (`ssm`, `ssmmessages`, `ec2messages`) with their dedicated endpoint security group.
   - `infra/envs/workload-platform` (`infra/modules/workload-compute`): Manages the `aws:SourceVpce`-bound node IAM role/policy/instance profile, dedicated primary private ENI, and IMDSv2-only encrypted EC2 instance.
2. **Publish an explicit cross-state contract via AWS Systems Manager Parameter Store (AWS DOP-C02 Domain 2):**
   - `workload-network` writes seven `String` parameters under `/aegis/workload/network/*` (`vpc_id`, `private_subnet_id`, `workload_security_group_id`, `default_security_group_id`, `vpce_ssm_id`, `vpce_ssmmessages_id`, `vpce_ec2messages_id`).
   - `workload-platform` resolves those parameters via `data "aws_ssm_parameter"` and validates ID formats (`vpc-*`, `subnet-*`, `sg-*`, `vpce-*`) through module validations, `precondition` blocks, and continuous `check` assertions.
   - Downstream deploy roles only need `ssm:GetParameter` on `arn:aws:ssm:<region>:<account>:parameter/aegis/workload/network/*` rather than raw S3 access to `workload-network`'s state file.
3. **Execute a pure declarative zero-destroy migration without simultaneous property mutations:**
   - Keep resource attributes and tags on migrated resources identical to `ADR-0003` during the boundary split (following the DOP/Terraform rule never to mix property changes with state imports/moves).
   - Use parameterized `import` blocks in `infra/envs/workload-network/imports.tf` (`var.migration_import_ids`, defaulting to `null` for greenfield runs and steady state) to adopt the 10 live network/PrivateLink resource instances.
   - Use `removed { lifecycle { destroy = false } }` blocks and `moved` blocks in `infra/envs/workload-platform/migrations.tf` to release the 10 network instances without API deletion and refactor the 6 compute/IAM instances from `module.workload_foundation` to `module.workload_compute`.

## Consequences

- **Mechanically verified `0 to destroy` migration in CI:** `.github/scripts/verify-zero-destroy-state-split.sh` checks out the pre-split monolith commit (`c515d6f`) in a temporary worktree, provisions it in LocalStack Student, imports the 10 live network resources into `workload-network` (asserting `10 to import, ... 0 to destroy`), verifies all 7 SSM Parameter Store contract entries, migrates `workload-platform` via `removed`/`moved` (asserting `0 to destroy` and identical pre/post VPC, ENI, and EC2 instance IDs), and confirms `detailed-exitcode = 0` on both states.
- **Ordered deployment lifecycle:** On a fresh environment, `workload-network` must be applied before `workload-platform` so the `/aegis/workload/network/*` SSM parameters exist before compute planning.
- **Explicit contract versioning:** Breaking changes to network topology require publishing new parameter paths (e.g., `/aegis/workload/network/v2/*`) rather than mutating in-use IDs underneath consumers, giving operators controlled cutover windows without hard stack export locks.
