provider "aws" {
  region  = var.aws_region
  profile = var.workload_aws_profile
}

module "workload_network" {
  source = "../../modules/workload-network"

  name_prefix                       = "aegis-workload"
  vpc_cidr_block                    = "10.40.0.0/16"
  private_subnet_cidr_block         = "10.40.10.0/24"
  availability_zone                 = "${var.aws_region}a"
  enable_ssm_private_admin          = true
  ssm_endpoint_services             = ["ssm", "ssmmessages", "ec2messages"]
  ssm_endpoints_private_dns_enabled = true
  attach_vpc_endpoint_policy        = var.attach_vpc_endpoint_policy
  allowed_https_egress_cidrs        = ["10.40.10.0/24"]
  ssm_contract_prefix               = var.ssm_contract_prefix

  # Preserve exact resource tags from ADR-0003 so importing live resources from the
  # pre-split monolith produces zero unnecessary in-place mutations (0 to destroy).
  tags = merge(var.tags, {
    Environment = "workload"
    ADR         = "ADR-0003"
  })
}

check "network_and_ssm_contract_invariants" {
  assert {
    condition     = length(module.workload_network.ssm_vpc_endpoint_ids) == 3
    error_message = "Continuous check failed: all three PrivateLink SSM Session Manager endpoints must remain provisioned."
  }

  assert {
    condition     = !contains(module.workload_network.allowed_https_egress_cidrs, "0.0.0.0/0")
    error_message = "Continuous check failed: workload HTTPS egress must never allow 0.0.0.0/0."
  }

  assert {
    condition     = length(module.workload_network.workload_security_group_ids) == 2
    error_message = "Continuous check failed: network contract must manage both workload and closed VPC default security groups."
  }

  assert {
    condition     = length(module.workload_network.ssm_contract_parameter_names) == 7
    error_message = "Continuous check failed: workload-network must publish all 7 SSM Parameter Store contract attributes."
  }
}
