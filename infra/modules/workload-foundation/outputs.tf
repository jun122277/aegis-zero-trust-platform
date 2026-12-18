output "vpc_id" {
  description = "ID of the isolated workload VPC."
  value       = aws_vpc.workload.id
}

output "private_subnet_id" {
  description = "ID of the private workload subnet."
  value       = aws_subnet.private.id
}

output "security_group_id" {
  description = "ID of the workload security group."
  value       = aws_security_group.workload.id
}

output "workload_security_group_ids" {
  description = "Explicitly managed closed security groups attached to the workload ENI."
  value = [
    aws_security_group.workload.id,
    aws_default_security_group.workload.id,
  ]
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
