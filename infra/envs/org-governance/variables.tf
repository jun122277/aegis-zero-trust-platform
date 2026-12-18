variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Primary region for IAM and Organizations control-plane operations."
}

variable "workload_aws_profile" {
  type        = string
  default     = "default"
  description = "AWS profile targeting the workload account (111111111111)."
}

variable "github_repository" {
  type        = string
  default     = "jun122277/aegis-zero-trust-platform"
  description = "GitHub repository authorized for keyless OIDC federation."
}

variable "allowed_oidc_subjects" {
  type = list(string)
  default = [
    "repo:jun122277/aegis-zero-trust-platform:ref:refs/heads/main",
    "repo:jun122277/aegis-zero-trust-platform:environment:production",
  ]
  description = "Strict OIDC subject claims permitted to assume the deployment role."
}

variable "allowed_regions" {
  type        = list(string)
  default     = ["us-east-1", "ap-northeast-1"]
  description = "Approved AWS operating regions enforced by the guardrail SCP."
}

variable "forensic_worm_bucket_arn" {
  type        = string
  default     = "arn:aws:s3:::aegis-forensic-worm-222222222222"
  description = "Cross-account WORM audit bucket ARN in security-audit (222222222222)."
}

variable "forensic_kms_key_arn" {
  type        = string
  default     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  description = "Cross-account encrypt-only KMS CMK ARN in security-audit (222222222222)."
}

variable "bootstrap_organization" {
  type        = bool
  default     = false
  description = "Enable only in standalone sandbox/LocalStack verification where no AWS Organization exists yet."
}

variable "organization_target_id" {
  type        = string
  default     = null
  description = "Existing AWS Organizations OU or Account ID to attach the guardrail SCP."
}
