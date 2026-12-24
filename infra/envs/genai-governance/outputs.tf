output "triage_runtime_role_arn" {
  description = "ARN of the Bedrock incident triage runtime IAM role."
  value       = module.genai_bedrock_governance.triage_runtime_role_arn
}

output "invocation_logging_role_arn" {
  description = "ARN of the Bedrock Model Invocation Logging WORM delivery IAM role."
  value       = module.genai_bedrock_governance.invocation_logging_role_arn
}

output "pinned_guardrail_identifier" {
  description = "Immutable versioned Bedrock Guardrail identifier enforced via IAM Condition."
  value       = module.genai_bedrock_governance.pinned_guardrail_identifier
}

output "ssm_governance_parameter_names" {
  description = "SSM Parameter Store contract keys published under /aegis/genai/governance/*."
  value       = module.genai_bedrock_governance.ssm_governance_parameter_names
}
