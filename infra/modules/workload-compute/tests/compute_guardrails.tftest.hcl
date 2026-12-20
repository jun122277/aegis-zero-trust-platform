provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

variables {
  name_prefix                = "aegis-workload"
  private_subnet_id          = "subnet-0123456789abcdef0"
  workload_security_group_id = "sg-0123456789abcdef1"
  default_security_group_id  = "sg-0123456789abcdef2"
  instance_ami_id            = "ami-024f768332f0"
  metadata_http_tokens       = "required"
  ssm_vpc_endpoint_ids = {
    ssm         = "vpce-0123456789abcdef3"
    ssmmessages = "vpce-0123456789abcdef4"
    ec2messages = "vpce-0123456789abcdef5"
  }
}

# ---------------------------------------------------------------------------
# Negative guardrails: IMDSv1, malformed contract IDs, and incomplete VPCE map
# ---------------------------------------------------------------------------
run "reject_imdsv1_optional_tokens" {
  command = plan

  variables {
    metadata_http_tokens = "optional"
  }

  expect_failures = [
    var.metadata_http_tokens,
  ]
}

run "reject_malformed_subnet_contract_id" {
  command = plan

  variables {
    private_subnet_id = "invalid-subnet-id"
  }

  expect_failures = [
    var.private_subnet_id,
  ]
}

run "reject_missing_vpce_contract_when_ssm_enabled" {
  command = plan

  variables {
    ssm_vpc_endpoint_ids = {
      ssm = "vpce-0123456789abcdef3"
    }
  }

  expect_failures = [
    aws_iam_policy.workload_ssm_session,
  ]
}

# ---------------------------------------------------------------------------
# Positive baseline: IMDSv2 compute + aws:SourceVpce-bound Session Manager IAM
# ---------------------------------------------------------------------------
run "plan_imdsv2_compute_with_vpce_bound_iam_profile" {
  command = plan

  assert {
    condition     = aws_instance.workload.metadata_options[0].http_tokens == "required" && aws_instance.workload.metadata_options[0].http_put_response_hop_limit == 1
    error_message = "The workload instance must require IMDSv2 tokens with hop limit 1."
  }

  assert {
    condition     = length(aws_instance.workload.network_interface) == 1 && alltrue([for network_interface in aws_instance.workload.network_interface : network_interface.device_index == 0 && network_interface.delete_on_termination == false])
    error_message = "The workload instance must attach the dedicated private ENI as its primary interface."
  }

  assert {
    condition     = aws_network_interface.workload.subnet_id == "subnet-0123456789abcdef0" && length(local.workload_security_group_ids) == 2
    error_message = "The primary ENI must bind to the contract private subnet and exact two managed security groups."
  }

  assert {
    condition     = aws_instance.workload.root_block_device[0].encrypted && aws_instance.workload.root_block_device[0].delete_on_termination
    error_message = "The root EBS volume must be encrypted and deleted on termination."
  }

  assert {
    condition = (
      aws_instance.workload.iam_instance_profile == "aegis-workload-node-profile" &&
      strcontains(aws_iam_policy.workload_ssm_session[0].policy, "aws:SourceVpce") &&
      strcontains(aws_iam_policy.workload_ssm_session[0].policy, "vpce-0123456789abcdef3") &&
      !strcontains(aws_iam_policy.workload_ssm_session[0].policy, "ssm:GetParameter") &&
      !strcontains(aws_iam_policy.workload_ssm_session[0].policy, "kms:Decrypt")
    )
    error_message = "The node IAM policy must bind Session Manager actions to the contract VPC endpoint IDs via aws:SourceVpce and omit Parameter Store/KMS decrypt permissions."
  }
}

run "plan_compute_without_ssm_profile" {
  command = plan

  variables {
    enable_ssm_private_admin = false
  }

  assert {
    condition     = length(aws_iam_role.workload_node) == 0 && length(aws_iam_instance_profile.workload_node) == 0 && output.instance_profile_name == null
    error_message = "Disabling PrivateLink SSM administration must omit node IAM role and instance profile."
  }
}
