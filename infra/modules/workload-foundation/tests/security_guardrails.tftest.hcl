provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

variables {
  name_prefix               = "aegis-workload"
  availability_zone         = "us-east-1a"
  instance_ami_id           = "ami-024f768332f0"
  metadata_http_tokens      = "required"
  vpc_cidr_block            = "10.40.0.0/16"
  private_subnet_cidr_block = "10.40.10.0/24"
}

run "reject_imdsv1_optional_tokens" {
  command = plan

  variables {
    metadata_http_tokens = "optional"
  }

  expect_failures = [
    var.metadata_http_tokens,
  ]
}

run "plan_private_imdsv2_encrypted_instance" {
  command = plan

  assert {
    condition     = aws_instance.workload.metadata_options[0].http_tokens == "required"
    error_message = "The workload instance must require IMDSv2 tokens."
  }

  assert {
    condition     = aws_subnet.private.map_public_ip_on_launch == false && aws_network_interface.workload.description == "Private primary interface for the isolated workload instance."
    error_message = "The private subnet must not auto-assign public IPv4 addresses and the workload must have a dedicated primary network interface."
  }

  assert {
    condition     = length(aws_instance.workload.network_interface) == 1 && alltrue([for network_interface in aws_instance.workload.network_interface : network_interface.device_index == 0 && network_interface.delete_on_termination == false])
    error_message = "The workload instance must use the dedicated private ENI as its primary interface."
  }

  assert {
    condition     = length(aws_network_interface.workload.security_groups) == 2
    error_message = "The workload ENI must attach only the explicitly managed workload and VPC default security groups."
  }

  assert {
    condition     = aws_instance.workload.root_block_device[0].encrypted && aws_instance.workload.root_block_device[0].delete_on_termination
    error_message = "The root volume must be encrypted and deleted with the instance."
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0 && length(aws_security_group.workload.egress) == 0
    error_message = "The workload security group must start with no ingress or egress rules."
  }

  assert {
    condition     = length(aws_default_security_group.workload.ingress) == 0 && length(aws_default_security_group.workload.egress) == 0
    error_message = "The VPC default security group must be managed with no ingress or egress rules."
  }
}
