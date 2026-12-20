provider "aws" {
  region  = var.aws_region
  profile = var.workload_aws_profile
}

# ---------------------------------------------------------------------------
# AWS DOP-C02 Cross-State Loose Coupling: Resolve Network Contract via SSM
# (Avoids CloudFormation-style hard export locks and full-tfstate S3 exposure)
# ---------------------------------------------------------------------------
data "aws_ssm_parameter" "vpc_id" {
  name            = "${var.ssm_contract_prefix}/vpc_id"
  with_decryption = false
}

data "aws_ssm_parameter" "private_subnet_id" {
  name            = "${var.ssm_contract_prefix}/private_subnet_id"
  with_decryption = false
}

data "aws_ssm_parameter" "workload_security_group_id" {
  name            = "${var.ssm_contract_prefix}/workload_security_group_id"
  with_decryption = false
}

data "aws_ssm_parameter" "default_security_group_id" {
  name            = "${var.ssm_contract_prefix}/default_security_group_id"
  with_decryption = false
}

data "aws_ssm_parameter" "ssm_vpce" {
  for_each        = toset(["ssm", "ssmmessages", "ec2messages"])
  name            = "${var.ssm_contract_prefix}/vpce_${each.value}_id"
  with_decryption = false
}

locals {
  resolved_vpc_id                     = nonsensitive(data.aws_ssm_parameter.vpc_id.value)
  resolved_private_subnet_id          = nonsensitive(data.aws_ssm_parameter.private_subnet_id.value)
  resolved_workload_security_group_id = nonsensitive(data.aws_ssm_parameter.workload_security_group_id.value)
  resolved_default_security_group_id  = nonsensitive(data.aws_ssm_parameter.default_security_group_id.value)
  resolved_ssm_vpc_endpoint_ids = {
    for svc, param in data.aws_ssm_parameter.ssm_vpce :
    svc => nonsensitive(param.value)
  }
}

module "workload_compute" {
  source = "../../modules/workload-compute"

  name_prefix                = "aegis-workload"
  private_subnet_id          = local.resolved_private_subnet_id
  workload_security_group_id = local.resolved_workload_security_group_id
  default_security_group_id  = local.resolved_default_security_group_id
  enable_ssm_private_admin   = true
  ssm_vpc_endpoint_ids       = local.resolved_ssm_vpc_endpoint_ids
  instance_ami_id            = var.instance_ami_id
  instance_type              = "t3.micro"
  metadata_http_tokens       = "required"
  root_volume_size_gib       = 20

  tags = merge(var.tags, {
    Environment = "workload"
    ADR         = "ADR-0003"
  })
}

check "compute_and_ssm_contract_security_invariants" {
  assert {
    condition     = startswith(local.resolved_vpc_id, "vpc-") && startswith(local.resolved_private_subnet_id, "subnet-")
    error_message = "Continuous check failed: SSM Parameter Store network contract did not return valid VPC and private subnet IDs."
  }

  assert {
    condition     = length(local.resolved_ssm_vpc_endpoint_ids) == 3 && alltrue([for svc, id in local.resolved_ssm_vpc_endpoint_ids : startswith(id, "vpce-")])
    error_message = "Continuous check failed: SSM Parameter Store contract must resolve all three PrivateLink SSM endpoint IDs."
  }

  assert {
    condition     = module.workload_compute.metadata_http_tokens == "required"
    error_message = "Continuous check failed: workload EC2 must require IMDSv2."
  }

  assert {
    condition     = !module.workload_compute.instance_has_public_ip
    error_message = "Continuous check failed: workload EC2 must not have a public IPv4 address."
  }

  assert {
    condition     = module.workload_compute.network_interface_subnet_id == local.resolved_private_subnet_id
    error_message = "Continuous check failed: workload EC2's primary network interface must remain in the private subnet."
  }

  assert {
    condition     = length(module.workload_compute.workload_security_group_ids) == 2
    error_message = "Continuous check failed: workload ENI must attach only the workload and closed VPC default security groups."
  }

  assert {
    condition     = module.workload_compute.root_volume_encrypted
    error_message = "Continuous check failed: workload EC2 root volume must be encrypted."
  }

  assert {
    condition     = module.workload_compute.instance_profile_name != null && module.workload_compute.instance_profile_name != ""
    error_message = "Continuous check failed: workload EC2 must attach the least-privilege SSM instance profile."
  }

  assert {
    condition     = !contains(module.workload_compute.ssm_allowed_iam_actions, "ssm:GetParameter") && !contains(module.workload_compute.ssm_allowed_iam_actions, "ssm:GetParameters")
    error_message = "Continuous check failed: workload node IAM policy must not grant Parameter Store secret-read actions."
  }

  assert {
    condition     = module.workload_compute.ssm_session_policy_json != null && strcontains(module.workload_compute.ssm_session_policy_json, "aws:SourceVpce")
    error_message = "Continuous check failed: workload node IAM policy must bind Session Manager actions to PrivateLink VPC endpoints via aws:SourceVpce."
  }
}
