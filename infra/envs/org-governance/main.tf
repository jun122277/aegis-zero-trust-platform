module "workload_guardrails" {
  source = "../../modules/org-iam-guardrails"

  name_prefix              = "aegis-workload"
  github_repository        = var.github_repository
  allowed_oidc_subjects    = var.allowed_oidc_subjects
  allowed_regions          = var.allowed_regions
  forensic_worm_bucket_arn = var.forensic_worm_bucket_arn
  forensic_kms_key_arn     = var.forensic_kms_key_arn
  bootstrap_organization   = var.bootstrap_organization
  organization_target_id   = var.organization_target_id

  tags = {
    Environment = "workload-governance"
    ADR         = "ADR-0001"
  }
}

check "scp_quota_and_oidc_boundary_invariants" {
  assert {
    condition     = module.workload_guardrails.scp_byte_length <= 5120
    error_message = "Continuous check failed: rendered SCP exceeds AWS 5,120-byte quota."
  }

  assert {
    condition     = endswith(module.workload_guardrails.permissions_boundary_arn, "aegis-workload-permissions-boundary")
    error_message = "Continuous check failed: unexpected permissions boundary ARN."
  }
}
