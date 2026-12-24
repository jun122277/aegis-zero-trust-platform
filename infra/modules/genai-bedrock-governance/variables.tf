variable "name_prefix" {
  type        = string
  default     = "aegis-genai"
  description = "Prefix applied to Bedrock PrivateLink endpoints, triage IAM roles, and SSM governance parameters."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-30 lowercase alphanumeric characters or hyphens."
  }
}

variable "vpc_id" {
  type        = string
  description = "Isolated Workload VPC ID resolved via the ADR-0004 SSM Parameter Store contract."

  validation {
    condition     = can(regex("^vpc-[a-f0-9]+$", var.vpc_id))
    error_message = "vpc_id must be a valid VPC identifier (vpc-*)."
  }
}

variable "private_subnet_id" {
  type        = string
  description = "Private workload subnet ID hosting Bedrock data-plane Interface VPC Endpoints."

  validation {
    condition     = can(regex("^subnet-[a-f0-9]+$", var.private_subnet_id))
    error_message = "private_subnet_id must be a valid subnet identifier (subnet-*)."
  }
}

variable "workload_security_group_id" {
  type        = string
  description = "Workload security group ID permitted to reach Bedrock data-plane PrivateLink endpoints over TCP 443."

  validation {
    condition     = can(regex("^sg-[a-f0-9]+$", var.workload_security_group_id))
    error_message = "workload_security_group_id must be a valid security group identifier (sg-*)."
  }
}

variable "enable_bedrock_privatelink" {
  type        = bool
  default     = true
  description = "Whether to provision isolated Interface VPC Endpoints for Bedrock data-plane services and enforce aws:SourceVpce."
}

variable "bedrock_runtime_endpoint_services" {
  type        = set(string)
  default     = ["bedrock-runtime", "bedrock-agent-runtime"]
  description = "Bedrock data-plane PrivateLink service short names exposed to runtime workloads. Control-plane services (bedrock, bedrock-agent) are prohibited on the runtime tier (AWS AIP-C01 Domain 2.3)."

  validation {
    condition = (
      length(var.bedrock_runtime_endpoint_services) == 2 &&
      alltrue([
        for svc in var.bedrock_runtime_endpoint_services :
        contains(["bedrock-runtime", "bedrock-agent-runtime"], svc)
      ])
    )
    error_message = "bedrock_runtime_endpoint_services must contain only the two Bedrock data-plane endpoints (bedrock-runtime, bedrock-agent-runtime); control-plane endpoints (bedrock, bedrock-agent) are forbidden on runtime tiers."
  }
}

variable "bedrock_endpoints_private_dns_enabled" {
  type        = bool
  default     = true
  description = "Whether to enable private DNS on Bedrock data-plane Interface VPC Endpoints."
}

variable "attach_vpc_endpoint_policy" {
  type        = bool
  default     = true
  description = "Whether to attach the account-scoped data-plane IAM policy document to Bedrock Interface VPC Endpoints."
}

variable "application_inference_profile_arn" {
  type        = string
  description = "Pinned Application Inference Profile ARN enforcing workload cost allocation tags and controlled regional routing (AWS AIP-C01 Domain 4)."

  validation {
    condition     = can(regex("^arn:aws:bedrock:[a-z]{2}-[a-z]+-[0-9]+:[0-9]{12}:application-inference-profile/[A-Za-z0-9][A-Za-z0-9._-]{2,127}$", var.application_inference_profile_arn))
    error_message = "application_inference_profile_arn must be an Application Inference Profile ARN (raw foundation-model/* ARNs are prohibited)."
  }
}

variable "guardrail_arn" {
  type        = string
  description = "Approved Amazon Bedrock Guardrail ARN enforced via bedrock:GuardrailIdentifier IAM conditions."

  validation {
    condition     = can(regex("^arn:aws:bedrock:[a-z]{2}-[a-z]+-[0-9]+:[0-9]{12}:guardrail/[A-Za-z0-9]{4,64}$", var.guardrail_arn))
    error_message = "guardrail_arn must be a valid Amazon Bedrock Guardrail ARN."
  }
}

variable "guardrail_version" {
  type        = string
  description = "Immutable published numeric Guardrail version required for runtime invocations (DRAFT is forbidden)."

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.guardrail_version))
    error_message = "guardrail_version must be an immutable positive integer release version (never DRAFT)."
  }
}

variable "knowledge_base_arn" {
  type        = string
  description = "Approved Amazon Bedrock Knowledge Base ARN hosting curated incident response runbooks."

  validation {
    condition     = can(regex("^arn:aws:bedrock:[a-z]{2}-[a-z]+-[0-9]+:[0-9]{12}:knowledge-base/[A-Za-z0-9]{4,64}$", var.knowledge_base_arn))
    error_message = "knowledge_base_arn must be a valid Amazon Bedrock Knowledge Base ARN."
  }
}

variable "invocation_log_worm_bucket_arn" {
  type        = string
  description = "Cross-account S3 Object Lock (WORM) bucket ARN storing full Bedrock Model Invocation Logging payloads."

  validation {
    condition     = can(regex("^arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.invocation_log_worm_bucket_arn))
    error_message = "invocation_log_worm_bucket_arn must be a valid S3 bucket ARN without wildcards."
  }
}

variable "invocation_log_kms_key_arn" {
  type        = string
  description = "Cross-account encrypt-only KMS CMK ARN in the security-audit account protecting Bedrock invocation logs."

  validation {
    condition     = can(regex("^arn:aws:kms:[a-z]{2}-[a-z]+-[0-9]+:[0-9]{12}:key/[a-f0-9-]+$", var.invocation_log_kms_key_arn))
    error_message = "invocation_log_kms_key_arn must be a valid KMS CMK ARN."
  }
}

variable "permissions_boundary_arn" {
  type        = string
  default     = null
  description = "Optional anti-escalation IAM permissions boundary ARN attached to Bedrock runtime and logging roles."
}

variable "ssm_governance_prefix" {
  type        = string
  default     = "/aegis/genai/governance"
  description = "Hierarchical SSM Parameter Store prefix publishing Bedrock governance contract identifiers."

  validation {
    condition = (
      can(regex("^/[a-z0-9][a-z0-9/_-]{2,80}[a-z0-9]$", var.ssm_governance_prefix)) &&
      !strcontains(var.ssm_governance_prefix, "//") &&
      length(split("/", var.ssm_governance_prefix)) >= 3
    )
    error_message = "ssm_governance_prefix must be a hierarchical path starting with '/' with at least two segments and no trailing slash."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to Bedrock governance resources."
}
