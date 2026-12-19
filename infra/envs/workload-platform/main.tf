provider "aws" {
  region  = var.aws_region
  profile = var.workload_aws_profile
}

module "workload_foundation" {
  source = "../../modules/workload-foundation"

  name_prefix                       = "aegis-workload"
  vpc_cidr_block                    = "10.40.0.0/16"
  private_subnet_cidr_block         = "10.40.10.0/24"
  availability_zone                 = "${var.aws_region}a"
  instance_ami_id                   = var.instance_ami_id
  instance_type                     = "t3.micro"
  metadata_http_tokens              = "required"
  root_volume_size_gib              = 20
  enable_ssm_private_admin          = true
  ssm_endpoint_services             = ["ssm", "ssmmessages", "ec2messages"]
  ssm_endpoints_private_dns_enabled = true
  attach_vpc_endpoint_policy        = var.attach_vpc_endpoint_policy
  allowed_https_egress_cidrs        = ["10.40.10.0/24"]

  tags = merge(var.tags, {
    Environment = "workload"
    ADR         = "ADR-0003"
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
    error_message = "Continuous check failed: workload ENI must attach only the workload and closed VPC default security groups."
  }

  assert {
    condition     = module.workload_foundation.root_volume_encrypted
    error_message = "Continuous check failed: workload EC2 root volume must be encrypted."
  }

  assert {
    condition     = length(module.workload_foundation.ssm_vpc_endpoint_ids) == 3
    error_message = "Continuous check failed: all three PrivateLink SSM Session Manager endpoints must remain provisioned."
  }

  assert {
    condition     = !contains(module.workload_foundation.allowed_https_egress_cidrs, "0.0.0.0/0")
    error_message = "Continuous check failed: workload HTTPS egress must never allow 0.0.0.0/0."
  }

  assert {
    condition     = module.workload_foundation.instance_profile_name != null && module.workload_foundation.instance_profile_name != ""
    error_message = "Continuous check failed: workload EC2 must attach the least-privilege SSM instance profile."
  }

  assert {
    condition     = !contains(module.workload_foundation.ssm_allowed_iam_actions, "ssm:GetParameter") && !contains(module.workload_foundation.ssm_allowed_iam_actions, "ssm:GetParameters")
    error_message = "Continuous check failed: workload node IAM policy must not grant Parameter Store secret-read actions."
  }

  assert {
    condition     = module.workload_foundation.ssm_session_policy_json != null && strcontains(module.workload_foundation.ssm_session_policy_json, "aws:SourceVpce")
    error_message = "Continuous check failed: workload node IAM policy must bind Session Manager actions to PrivateLink VPC endpoints via aws:SourceVpce."
  }
}
