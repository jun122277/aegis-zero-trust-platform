provider "aws" {
  region  = var.aws_region
  profile = var.workload_aws_profile
}

module "workload_foundation" {
  source = "../../modules/workload-foundation"

  name_prefix               = "aegis-workload"
  vpc_cidr_block            = "10.40.0.0/16"
  private_subnet_cidr_block = "10.40.10.0/24"
  availability_zone         = "${var.aws_region}a"
  instance_ami_id           = var.instance_ami_id
  instance_type             = "t3.micro"
  metadata_http_tokens      = "required"
  root_volume_size_gib      = 20

  tags = merge(var.tags, {
    Environment = "workload"
    ADR         = "ADR-0002"
  })
}

check "network_and_compute_security_invariants" {
  assert {
    condition     = module.workload_foundation.metadata_http_tokens == "required"
    error_message = "Continuous check failed: workload EC2 must require IMDSv2."
  }

  assert {
    condition     = !module.workload_foundation.instance_has_public_ip
    error_message = "Continuous check failed: workload EC2 must not have a public IPv4 address."
  }

  assert {
    condition     = module.workload_foundation.network_interface_subnet_id == module.workload_foundation.private_subnet_id
    error_message = "Continuous check failed: workload EC2's primary network interface must remain in the private subnet."
  }

  assert {
    condition     = length(module.workload_foundation.workload_security_group_ids) == 2
    error_message = "Continuous check failed: workload ENI must attach only the two explicitly managed, closed security groups."
  }

  assert {
    condition     = module.workload_foundation.root_volume_encrypted
    error_message = "Continuous check failed: workload EC2 root volume must be encrypted."
  }
}
