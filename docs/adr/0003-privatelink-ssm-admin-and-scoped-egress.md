# ADR-0003: PrivateLink SSM administration path, scoped VPC egress, and custom node IAM

- **Status:** Accepted
- **Date:** 2026-12-20
- **Issue:** [#11](https://github.com/jun122277/aegis-zero-trust-platform/issues/11)

## Context

[ADR-0002](0002-private-workload-vpc-and-imdsv2.md) intentionally left the initial Workload EC2 instance with zero ingress and zero egress rules so no implicit network path existed before choosing an administration model. At the same time, [ADR-0001](0001-multi-account-worm-audit-and-no-kill-quarantine.md) requires incident responders to inspect live quarantined containers (`crictl`, `/proc`) on worker nodes without terminating pods, opening inbound SSH/bastion ports, or adding a NAT Gateway `0.0.0.0/0` route that would enable command-and-control (C2) callbacks or data exfiltration.

Attaching AWS's managed `AmazonSSMManagedInstanceCore` policy directly to worker nodes also introduces unnecessary post-exploitation blast radius because that managed policy allows `ssm:GetParameter`, `ssm:GetParameters`, and `ssm:GetParametersByPath` on `*`.

## Decision

- Keep zero Internet Gateway, zero NAT Gateway, zero default route, zero public IPv4 assignment, and zero inbound rules on `aws_security_group.workload` (no SSH `22/tcp` or bastion host).
- Provision the three Interface VPC Endpoints required for AWS Systems Manager Session Manager (`ssm`, `ssmmessages`, `ec2messages`) inside the private subnet with private DNS enabled:
  - Attach a dedicated endpoint security group (`aws_security_group.ssm_endpoints`) that accepts `TCP 443` only from `aws_security_group.workload` and defines `egress = []`.
  - Attach a VPC endpoint policy restricting allowed actions to Session Manager registration/channel verbs and requiring `aws:PrincipalAccount` to match the workload account.
- Permit `TCP 443` outbound on `aws_security_group.workload` exclusively to explicit private CIDRs (`10.40.10.0/24` by default). Enforce at `plan` time that `0.0.0.0/0` and prefixes broader than `/16` are rejected, and assert via a resource `precondition` that every allowed egress CIDR falls inside `vpc_cidr_block`.
- Attach a custom least-privilege EC2 instance profile (`aegis-workload-node-profile`) instead of `AmazonSSMManagedInstanceCore`:
  - Grant only `ssm:UpdateInstanceInformation`, the four `ssmmessages` control/data channel verbs, and the six `ec2messages` verbs—explicitly omitting `ssm:GetParameter*`, S3 read/delete, and `kms:Decrypt`.
  - Bind every IAM statement to the VPC's interface endpoint IDs via `aws:SourceVpce` so temporary IMDSv2 credentials cannot be replayed from outside the Workload VPC.

## Consequences

- **Contained lateral movement and credential replay:** Even if a container escape (`T1611`) reaches the host where IMDSv2 hop limit is 1, the node role cannot read Parameter Store secrets or decrypt audit vaults, and exfiltrated credentials fail IAM evaluation outside the VPC's PrivateLink endpoints. Workload-to-workload lateral movement on `TCP 443` remains blocked because `aws_security_group.workload` retains `ingress = []`.
- **Additional run-command artifacts require explicit opt-in:** Because S3 access and S3 Gateway endpoints are omitted from this node profile, features that depend on S3 (such as SSM Distributor packages or S3 session transcript archival) will require a separately scoped endpoint and write-only policy when introduced.
- **LocalStack CI scope:** LocalStack Student CI (`EC2_VM_MANAGER=mock`) applies the VPC endpoints, security groups, custom `aws:SourceVpce`-bound IAM role/instance profile, and EC2 baseline, verifies live `DescribeVpcEndpoints` count and zero Terraform drift, and executes four negative `expect_failures` guardrails. LocalStack `2026.12.0` drops the top-level `"Version": "2012-10-17"` key when reading back custom `aws_vpc_endpoint` policies via `DescribeVpcEndpoints`; rather than adding `lifecycle { ignore_changes = [policy] }` (which would mask real endpoint policy drift in AWS), `attach_vpc_endpoint_policy` defaults to `true` (exercised by `terraform test`) while the LocalStack zero-drift job sets `TF_VAR_attach_vpc_endpoint_policy=false`. Because LocalStack uses the mock EC2 manager without booting a guest OS, CI proves API configuration and policy wiring rather than live PrivateLink packet routing or `amazon-ssm-agent` WebSocket registration in AWS.
- **Prepared for non-destructive state split:** Keeping network primitives, PrivateLink endpoints, IAM, and compute together in `infra/envs/workload-platform` sets up a realistic multi-resource `0 to destroy` network/workload state migration in the subsequent refactoring PR.
