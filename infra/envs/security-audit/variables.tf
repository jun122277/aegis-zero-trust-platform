variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Primary region hosting the immutable forensic audit vault."
}

variable "audit_aws_profile" {
  type        = string
  default     = "sec-account"
  description = "AWS shared credentials/SSO profile targeting the dedicated security-audit account."
}

variable "workload_account_id" {
  type        = string
  default     = "111111111111"
  description = "AWS Account ID of the production workload environment."
}

variable "audit_bucket_name" {
  type        = string
  default     = "aegis-forensic-worm-222222222222"
  description = "Globally unique S3 Object Lock WORM bucket name."
}

variable "retention_days" {
  type        = number
  default     = 90
  description = "Immutable WORM retention window in days."
}
