output "scp_policy_json" {
  description = "Rendered AWS Organizations guardrail SCP JSON document."
  value       = data.aws_iam_policy_document.workload_scp.json
}

output "scp_byte_length" {
  description = "Byte length of the rendered SCP document (must remain <= 5120 bytes)."
  value       = length(data.aws_iam_policy_document.workload_scp.json)
}

output "scp_policy_id" {
  description = "AWS Organizations SCP ID when managed by this stack."
  value       = local.manage_scp ? aws_organizations_policy.workload_scp[0].id : null
}

output "permissions_boundary_arn" {
  description = "ARN of the anti-escalation IAM Permissions Boundary policy."
  value       = aws_iam_policy.workload_boundary.arn
}

output "github_oidc_provider_arn" {
  description = "ARN of the GitHub Actions IAM OIDC Identity Provider."
  value       = aws_iam_openid_connect_provider.github_actions.arn
}

output "github_oidc_role_arn" {
  description = "ARN of the keyless GitHub Actions OIDC IAM Role."
  value       = aws_iam_role.github_oidc_deployer.arn
}

output "forensic_shipper_policy_arn" {
  description = "ARN of the append-only cross-account forensic WORM shipper IAM policy."
  value       = aws_iam_policy.forensic_evidence_shipper.arn
}
