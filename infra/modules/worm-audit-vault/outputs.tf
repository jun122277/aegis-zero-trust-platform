output "bucket_id" {
  description = "Name of the immutable WORM audit S3 bucket."
  value       = aws_s3_bucket.worm.id
}

output "bucket_arn" {
  description = "ARN of the immutable WORM audit S3 bucket."
  value       = aws_s3_bucket.worm.arn
}

output "kms_key_arn" {
  description = "ARN of the cross-account audit KMS CMK."
  value       = aws_kms_key.audit.arn
}

output "kms_alias_name" {
  description = "Alias name of the cross-account audit KMS CMK."
  value       = aws_kms_alias.audit.name
}

output "audit_account_id" {
  description = "AWS Account ID hosting the isolated security audit vault."
  value       = data.aws_caller_identity.audit.account_id
}
