# ADR-0002: Private Workload VPC and IMDSv2-only compute

- **Status:** Accepted
- **Date:** 2026-12-19
- **Issue:** [#9](https://github.com/jun122277/aegis-zero-trust-platform/issues/9)

## Context

The platform needs a concrete AWS foundation that demonstrates the SAP, Terraform, and CKS security decisions behind the repository. The first Workload state should make its network boundary and instance metadata policy visible before the later non-destructive network/workload state split.

## Decision

- Start with one Terraform root state containing the Workload VPC, private subnet, route table, security group, and one EC2 workload instance. This keeps the first deployment reviewable; a later migration can split the state with a reviewed `removed`/`import` or `moved` workflow.
- Do not create an Internet Gateway, NAT gateway, public IPv4 assignment, or default route in this baseline.
- Manage both the workload security group and the VPC default security group with no ingress or egress rules. Attach both closed groups to the workload ENI so the effective network boundary stays explicit and the VPC default cannot add implicit access.
- Create a dedicated network interface in the private subnet and attach it as the EC2 primary interface. This avoids requesting a public IPv4 association at instance launch and makes the private network attachment explicit.
- Require IMDSv2 (`HttpTokens=required`), use hop limit 1, disable instance metadata tags, and encrypt the root EBS volume.
- Keep the AMI as an input. The default AMI ID is a LocalStack fixture and must be replaced by an approved, region-specific AMI before use in AWS.

## Consequences

- The instance is intentionally isolated and is not remotely manageable in this first PR. A later change must choose a controlled administration path, such as SSM interface endpoints and a least-privilege instance profile, before allowing egress.
- CI uses LocalStack's mock EC2 manager and registers a disposable synthetic AMI through `RegisterImage` to create and inspect the requested API resource state without booting a guest OS or granting the emulator access to the runner's Docker socket. The root environment's default AMI is a LocalStack Docker-backed fixture; use an approved regional AMI when deploying to AWS. In this LocalStack mock setup, the EC2 readback includes the VPC's default security group alongside the explicitly requested group. Managing that default group with no rules and listing it explicitly keeps the attachment stable and closed. LocalStack documents that its EC2 metadata service can fall back to IMDSv1 when a request omits the token header; therefore this CI check does not claim to prove AWS runtime rejection of IMDSv1. The Terraform validation and an AWS sandbox runtime check remain separate evidence.
- Keeping one root state now makes the later state split a deliberate migration exercise with an explicit zero-destroy proof.
