# ADR-0005: Portable OpenMetrics/PromQL in CI and ADOT → AMP/AMG production observability

- **Status:** Accepted
- **Date:** 2026-12-21
- **Technical Domain:** AWS SAP & DOP-C02 (Domain 4: Monitoring & Observability / Domain 6: Closed-VPC Data Perimeter) / CKA & SRE (SLO Alerting)

## Context

`aegis-zero-trust-platform` requires runtime SLI/SLO metrics (request latency, error budget burn rate) and security telemetry (HMAC verification failures, quarantine actions, controller liveness heartbeats) to drive automated canary rollbacks and detect silent agent impairment (`T1070` / `T1562`).

Running a stateful Prometheus TSDB and self-managed Grafana inside the Workload Kubernetes cluster introduces two production drawbacks:

1. **Operational overhead and fate-sharing:** Cluster upgrades, persistent volume scaling, and Grafana patching/database backups add undifferentiated operational toil, and a cluster-wide failure or compromise risks losing the metrics needed for incident triage.
2. **CI fidelity constraints:** In AWS, **Amazon Managed Service for Prometheus (AMP)** paired with **Amazon Managed Grafana (AMG)** solves both problems, but AMG requires **AWS IAM Identity Center** (or an external SAML 2.0 IdP) plus per-editor licensing, and LocalStack does not execute end-to-end AMP PromQL rule evaluation and AMG dashboard rendering. Adding unverified `aws_prometheus_workspace` / `aws_grafana_workspace` stubs to `infra/` would violate this repository's rule that every committed Terraform resource is applied and verified in CI.

## Decision

1. **Implement portable OpenMetrics endpoints and standard PromQL rules in the repository:**
   - Expose standard `/metrics` endpoints on the Go services (Order API and Auto-Quarantine Controller).
   - Author recording and alerting rules (multi-window SLO burn-rate alerts and agent heartbeat absence checks) in standard PromQL YAML compatible with both OSS Prometheus (exercised in Kind CI at `$0` cost) and **AMP Rule Groups**.
2. **Omit unverified AMP/AMG Terraform scaffolding from LocalStack CI:**
   - Keep `infra/` strictly limited to AWS resources whose API state, IAM guardrails, and zero-drift behavior are mechanically verified in LocalStack Student CI.
3. **Define ADOT → AMP + AMG as the production AWS multi-account observability topology:**
   - Run stateless **AWS Distro for OpenTelemetry (ADOT) Collector** agents in Kubernetes using **IAM Roles for Service Accounts (IRSA)** with least-privilege `aps:RemoteWrite` (SigV4) permissions.
   - Route metric ingestion privately through an **Interface VPC Endpoint (`com.amazonaws.<region>.aps-workspaces`)** with `aws:SourceVpce` / `aws:PrincipalAccount` boundary controls, preserving the zero-IGW / zero-NAT closed-VPC posture from [ADR-0002](0002-private-workload-vpc-and-imdsv2.md) and [ADR-0003](0003-privatelink-ssm-admin-and-scoped-egress.md).
   - Store metrics in **AMP** within a dedicated observability/security account (isolating telemetry from Workload cluster compromise, consistent with [ADR-0001](0001-multi-account-worm-audit-and-no-kill-quarantine.md)) and visualize/alert via **AMG** authenticated through **AWS IAM Identity Center**.

## Consequences

- **Zero-stub CI integrity:** Every `.tf` resource in the repository continues to pass real `apply` and zero-drift verification in CI without dead or unverified HCL.
- **Zero-rewrite production portability:** Because AMP ingests standard Prometheus remote-write payloads and evaluates standard PromQL rule groups, the Go `/metrics` instrumentation and PromQL alert definitions tested in Kind CI transfer to ADOT + AMP without application code or query changes.
- **Closed-network operational alignment:** Using `com.amazonaws.<region>.aps-workspaces` PrivateLink endpoints avoids introducing a NAT Gateway solely for telemetry egress.
