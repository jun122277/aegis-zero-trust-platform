output "workload_security_group_ids" {
  description = "Explicitly managed security groups attached to the workload ENI."
  value       = local.workload_security_group_ids
}

output "instance_role_arn" {
  description = "ARN of the least-privilege IAM role attached to the workload instance profile."
  value       = var.enable_ssm_private_admin ? aws_iam_role.workload_node[0].arn : null
}

output "instance_profile_name" {
  description = "Name of the EC2 instance profile attached to the workload node."
  value       = var.enable_ssm_private_admin ? aws_iam_instance_profile.workload_node[0].name : null
}

output "ssm_allowed_iam_actions" {
  description = "Exact IAM actions permitted by the custom Session Manager node policy."
  value       = var.enable_ssm_private_admin ? local.ssm_allowed_actions : []
}

output "ssm_session_policy_json" {
  description = "Rendered JSON document for the custom Session Manager node IAM policy."
  value       = var.enable_ssm_private_admin ? aws_iam_policy.workload_ssm_session[0].policy : null
}

output "network_interface_id" {
  description = "ID of the private primary network interface attached to the workload instance."
  value       = aws_network_interface.workload.id
}

output "network_interface_subnet_id" {
  description = "Subnet hosting the workload instance's primary network interface."
  value       = aws_network_interface.workload.subnet_id
}

output "instance_id" {
  description = "ID of the hardened workload instance."
  value       = aws_instance.workload.id
}

output "instance_private_ip" {
  description = "Private IPv4 address assigned to the workload instance."
  value       = aws_instance.workload.private_ip
}

output "instance_has_public_ip" {
  description = "Whether the workload instance has a public IPv4 address."
  value       = aws_instance.workload.public_ip != null && aws_instance.workload.public_ip != ""
}

output "metadata_http_tokens" {
  description = "Effective metadata token mode configured on the instance."
  value       = aws_instance.workload.metadata_options[0].http_tokens
}

output "root_volume_encrypted" {
  description = "Whether the root EBS volume is encrypted."
  value       = aws_instance.workload.root_block_device[0].encrypted
}
