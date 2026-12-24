output "triage_runtime_role_arn" {
  description = "ARN of the least-privilege Bedrock incident triage runtime IAM role."
  value       = aws_iam_role.triage_runtime.arn
}

output "triage_runtime_policy_json" {
  description = "Rendered IAM policy JSON enforcing bedrock:GuardrailIdentifier, Application Inference Profile, and aws:SourceVpce."
  value       = aws_iam_policy.triage_runtime.policy
}

output "invocation_logging_role_arn" {
  description = "ARN of the Confused-Deputy-protected Bedrock Model Invocation Logging IAM role."
  value       = aws_iam_role.invocation_logging.arn
}

output "pinned_guardrail_identifier" {
  description = "Immutable versioned Bedrock Guardrail identifier (<guardrail-arn>:<version>)."
  value       = local.pinned_guardrail_identifier
}

output "bedrock_data_plane_vpc_endpoint_ids" {
  description = "Map of Bedrock data-plane service names to provisioned Interface VPC Endpoint IDs."
  value = {
    for svc, ep in aws_vpc_endpoint.bedrock_data_plane :
    svc => ep.id
  }
}

output "ssm_governance_parameter_names" {
  description = "Sorted list of SSM Parameter Store governance contract names published under ssm_governance_prefix."
  value       = sort([for p in aws_ssm_parameter.genai_contract : p.name])
}
