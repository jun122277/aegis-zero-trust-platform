variable "bucket_name" {
  type        = string
  description = "Globally unique immutable audit and forensic evidence S3 bucket name."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must conform to AWS S3 naming rules (3-63 lowercase alphanumeric, dots, or hyphens)."
  }
}

variable "workload_account_id" {
  type        = string
  description = "Trusted workload AWS account ID allowed append-only forensic evidence delivery."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.workload_account_id))
    error_message = "workload_account_id must be a 12-digit AWS account ID."
  }
}

variable "retention_days" {
  type        = number
  default     = 90
  description = "Default WORM retention period in days for forensic evidence and audit logs."

  validation {
    condition     = var.retention_days >= 30
    error_message = "Forensic WORM retention_days must be at least 30 days to satisfy incident investigation SLA."
  }
}

variable "object_lock_mode" {
  type        = string
  default     = "COMPLIANCE"
  description = "S3 Object Lock retention mode (COMPLIANCE prevents even root deletion during retention)."

  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be COMPLIANCE or GOVERNANCE."
  }
}

variable "kms_deletion_window_days" {
  type        = number
  default     = 30
  description = "Waiting period in days before KMS CMK deletion completes."

  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30
    error_message = "kms_deletion_window_days must be between 7 and 30 days."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Common governance tags applied to all audit vault resources."
}
