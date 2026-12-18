output "vpc_id" {
  description = "Workload VPC ID."
  value       = module.workload_foundation.vpc_id
}

output "private_subnet_id" {
  description = "Workload private subnet ID."
  value       = module.workload_foundation.private_subnet_id
}

output "workload_network_interface_id" {
  description = "ID of the workload instance's dedicated private primary network interface."
  value       = module.workload_foundation.network_interface_id
}

output "workload_instance_id" {
  description = "Hardened workload instance ID."
  value       = module.workload_foundation.instance_id
}

output "workload_instance_private_ip" {
  description = "Private IPv4 address of the workload instance."
  value       = module.workload_foundation.instance_private_ip
}
