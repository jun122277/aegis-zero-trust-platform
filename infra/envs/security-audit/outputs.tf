output "forensic_worm_bucket_id" {
  description = "Immutable WORM bucket ID receiving CloudTrail, K8s Audit, and Falco Pod snapshots."
  value       = module.forensic_worm_vault.bucket_id
}

output "forensic_worm_bucket_arn" {
  description = "ARN of the WORM forensic S3 bucket."
  value       = module.forensic_worm_vault.bucket_arn
}

output "forensic_kms_key_arn" {
  description = "ARN of the encrypt-only cross-account KMS CMK."
  value       = module.forensic_worm_vault.kms_key_arn
}

output "audit_account_id" {
  description = "Verified AWS Account ID of the security-audit environment."
  value       = module.forensic_worm_vault.audit_account_id
}
