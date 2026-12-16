module "forensic_worm_vault" {
  source = "../../modules/worm-audit-vault"

  bucket_name         = var.audit_bucket_name
  workload_account_id = var.workload_account_id
  retention_days      = var.retention_days
  object_lock_mode    = "COMPLIANCE"

  tags = {
    Environment = "security-audit"
    ADR         = "ADR-0001"
  }
}

check "multi_account_blast_radius_isolation" {
  assert {
    condition     = module.forensic_worm_vault.audit_account_id != var.workload_account_id
    error_message = "Continuous check failed: security-audit vault account matches workload_account_id."
  }
}
