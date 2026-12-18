output "github_oidc_role_arn" {
  description = "Keyless GitHub Actions OIDC IAM Role ARN constrained by permissions boundary."
  value       = module.workload_guardrails.github_oidc_role_arn
}

output "permissions_boundary_arn" {
  description = "Anti-escalation IAM Permissions Boundary policy ARN."
  value       = module.workload_guardrails.permissions_boundary_arn
}

output "scp_byte_length" {
  description = "Byte length of the rendered preventive SCP document."
  value       = module.workload_guardrails.scp_byte_length
}

output "scp_policy_id" {
  description = "AWS Organizations SCP ID (when attached)."
  value       = module.workload_guardrails.scp_policy_id
}
