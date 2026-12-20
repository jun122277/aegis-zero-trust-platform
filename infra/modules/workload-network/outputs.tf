output "vpc_id" {
  description = "ID of the isolated workload VPC."
  value       = aws_vpc.workload.id
}

output "private_subnet_id" {
  description = "ID of the private workload subnet."
  value       = aws_subnet.private.id
}

output "private_route_table_id" {
  description = "ID of the private subnet route table (no default Internet or NAT route)."
  value       = aws_route_table.private.id
}

output "security_group_id" {
  description = "ID of the workload security group."
  value       = aws_security_group.workload.id
}

output "default_security_group_id" {
  description = "ID of the explicitly closed VPC default security group."
  value       = aws_default_security_group.workload.id
}

output "workload_security_group_ids" {
  description = "Explicitly managed security groups intended for workload ENIs."
  value       = local.workload_security_group_ids
}

output "allowed_https_egress_cidrs" {
  description = "Effective IPv4 CIDRs permitted for TCP 443 egress from the workload security group."
  value       = local.effective_https_egress_cidrs
}

output "ssm_endpoint_security_group_id" {
  description = "ID of the security group protecting the PrivateLink SSM interface endpoints."
  value       = var.enable_ssm_private_admin ? aws_security_group.ssm_endpoints[0].id : null
}

output "ssm_vpc_endpoint_ids" {
  description = "Map of SSM service short names to their Interface VPC Endpoint IDs."
  value       = { for svc, ep in aws_vpc_endpoint.ssm : svc => ep.id }
}

output "ssm_vpc_endpoint_services" {
  description = "List of regional PrivateLink SSM service names provisioned inside the VPC."
  value       = [for svc in sort(tolist(keys(aws_vpc_endpoint.ssm))) : aws_vpc_endpoint.ssm[svc].service_name]
}

output "ssm_contract_parameter_names" {
  description = "Sorted list of SSM Parameter Store paths published as the cross-state network contract."
  value       = sort([for k, param in aws_ssm_parameter.network_contract : param.name])
}
