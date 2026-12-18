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
    condition     = aws_instance.workload.associate_public_ip_address == false && aws_subnet.private.map_public_ip_on_launch == false
    error_message = "The workload subnet and instance must not assign public IPv4 addresses."
  }

  assert {
    condition     = aws_instance.workload.root_block_device[0].encrypted && aws_instance.workload.root_block_device[0].delete_on_termination
    error_message = "The root volume must be encrypted and deleted with the instance."
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0 && length(aws_security_group.workload.egress) == 0
    error_message = "The workload security group must start with no ingress or egress rules."
  }
}
