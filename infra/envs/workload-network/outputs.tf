output "vpc_id" {
  description = "Workload VPC ID."
  value       = module.workload_network.vpc_id
}

output "private_subnet_id" {
  description = "Workload private subnet ID."
  value       = module.workload_network.private_subnet_id
}

output "ssm_vpc_endpoint_ids" {
  description = "Interface VPC Endpoint IDs for private Systems Manager Session Manager channels."
  value       = module.workload_network.ssm_vpc_endpoint_ids
}

output "ssm_contract_parameter_names" {
  description = "SSM Parameter Store paths published as the cross-state network contract."
  value       = module.workload_network.ssm_contract_parameter_names
}
