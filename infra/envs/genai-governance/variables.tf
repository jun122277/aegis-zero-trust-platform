variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Primary AWS region hosting Bedrock data-plane endpoints and inference profile."
}

variable "workload_aws_profile" {
  type        = string
  default     = "default"
  description = "AWS CLI profile targeting the workload account (111111111111)."
}

variable "network_ssm_contract_prefix" {
  type        = string
  default     = "/aegis/workload/network"
  description = "SSM Parameter Store prefix published by workload-network (ADR-0004 loose-coupling contract)."
}

variable "ssm_governance_prefix" {
  type        = string
  default     = "/aegis/genai/governance"
  description = "SSM Parameter Store prefix publishing GenAI governance contract attributes."
}

variable "enable_bedrock_privatelink" {
  type        = bool
  default     = true
  description = "Whether to provision Bedrock data-plane Interface VPC Endpoints inside the isolated Workload VPC."
}

variable "attach_vpc_endpoint_policy" {
  type        = bool
  default     = true
  description = "Whether to attach the account-scoped IAM policy document to Bedrock Interface VPC Endpoints."
}

variable "application_inference_profile_arn" {
  type        = string
  default     = "arn:aws:bedrock:us-east-1:111111111111:application-inference-profile/aegis-sre-triage-prod"
  description = "Application Inference Profile ARN for cost-attributed incident triage inference."
}

variable "guardrail_arn" {
  type        = string
  default     = "arn:aws:bedrock:us-east-1:111111111111:guardrail/aegisgr01prod"
  description = "Approved Bedrock Guardrail ARN."
}

variable "guardrail_version" {
  type        = string
  default     = "3"
  description = "Immutable published numeric Bedrock Guardrail version."
}

variable "knowledge_base_arn" {
  type        = string
  default     = "arn:aws:bedrock:us-east-1:111111111111:knowledge-base/aegiskb01prod"
  description = "Approved Bedrock Knowledge Base ARN for incident response runbooks."
}

variable "invocation_log_worm_bucket_arn" {
  type        = string
  default     = "arn:aws:s3:::aegis-audit-worm-222222222222"
  description = "Cross-account S3 Object Lock (WORM) bucket ARN in security-audit (222222222222)."
}

variable "invocation_log_kms_key_arn" {
  type        = string
  default     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  description = "Cross-account encrypt-only KMS CMK ARN in security-audit (222222222222)."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to GenAI governance resources."
}
