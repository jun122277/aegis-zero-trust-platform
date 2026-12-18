variable "name_prefix" {
  type        = string
  default     = "aegis-workload"
  description = "Prefix applied to IAM permissions boundary, OIDC roles, and SCP policies."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-30 lowercase alphanumeric characters or hyphens."
  }
}

variable "github_repository" {
  type        = string
  description = "Exact GitHub owner/repository allowed to federate via OIDC (wildcards forbidden)."

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository)) && !strcontains(var.github_repository, "*")
    error_message = "github_repository must be an exact 'owner/repo' slug without wildcards."
  }
}

variable "allowed_oidc_subjects" {
  type        = list(string)
  description = "Explicit GitHub OIDC 'sub' claims (e.g., pinned branch ref or environment). Wildcards ('*') are forbidden."

  validation {
    condition = (
      length(var.allowed_oidc_subjects) > 0 &&
      alltrue([
        for s in var.allowed_oidc_subjects :
        startswith(s, "repo:${var.github_repository}:") &&
        !strcontains(s, "*") &&
        length(trimprefix(s, "repo:${var.github_repository}:")) >= 4
      ])
    )
    error_message = "Every allowed_oidc_subjects entry must match 'repo:<owner>/<repo>:<explicit-ref-or-env>' and must NEVER contain '*' wildcards."
  }
}

variable "allowed_regions" {
  type        = list(string)
  default     = ["us-east-1", "ap-northeast-1"]
  description = "Approved AWS regions permitted by the regional guardrail SCP."

  validation {
    condition = (
      length(var.allowed_regions) > 0 &&
      alltrue([for r in var.allowed_regions : can(regex("^[a-z]{2}-[a-z]+-[0-9]+$", r))])
    )
    error_message = "allowed_regions must contain at least one explicit AWS region code (e.g., us-east-1, ap-northeast-1) without wildcards."
  }
}

variable "forensic_worm_bucket_arn" {
  type        = string
  description = "Cross-account S3 Object Lock (WORM) bucket ARN in the security-audit account."

  validation {
    condition     = can(regex("^arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.forensic_worm_bucket_arn))
    error_message = "forensic_worm_bucket_arn must be a valid S3 bucket ARN without wildcards."
  }
}

variable "forensic_kms_key_arn" {
  type        = string
  description = "Cross-account encrypt-only KMS CMK ARN in the security-audit account."

  validation {
    condition     = can(regex("^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-f0-9-]+$", var.forensic_kms_key_arn))
    error_message = "forensic_kms_key_arn must be a valid KMS key ARN."
  }
}

variable "bootstrap_organization" {
  type        = bool
  default     = false
  description = "Whether to bootstrap an AWS Organization root (true for sandbox/LocalStack verification; false when attaching to an existing Organization)."
}

variable "organization_target_id" {
  type        = string
  default     = null
  description = "Existing AWS Organizations OU or Account ID to attach the guardrail SCP when bootstrap_organization is false."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Common governance tags applied to IAM and Organizations guardrail resources."
}
