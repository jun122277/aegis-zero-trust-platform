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

# ---------------------------------------------------------------------------
# Negative guardrails: insecure metadata, egress, and endpoint configs fail plan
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

run "reject_wildcard_internet_egress" {
  command = plan

  variables {
    allowed_https_egress_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [
    var.allowed_https_egress_cidrs,
  ]
}

run "reject_external_non_vpc_egress_cidr" {
  command = plan

  variables {
    allowed_https_egress_cidrs = ["203.0.113.0/24"]
  }

  expect_failures = [
    aws_security_group.workload,
  ]
}

run "reject_unapproved_or_partial_ssm_endpoints" {
  command = plan

  variables {
    ssm_endpoint_services = ["ssm", "s3"]
  }

  expect_failures = [
    var.ssm_endpoint_services,
  ]
}

# ---------------------------------------------------------------------------
# Positive baseline: PrivateLink SSM endpoints, scoped 443 egress & custom IAM
# ---------------------------------------------------------------------------
run "plan_private_imdsv2_and_ssm_privatelink_admin" {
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
    condition     = length(local.workload_security_group_ids) == 2
    error_message = "The workload ENI must attach only the explicitly managed workload and VPC default security groups."
  }

  assert {
    condition     = aws_instance.workload.root_block_device[0].encrypted && aws_instance.workload.root_block_device[0].delete_on_termination
    error_message = "The root volume must be encrypted and deleted with the instance."
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0
    error_message = "The workload security group must maintain zero inbound rules (no SSH or bastion ports)."
  }

  assert {
    condition = (
      length(aws_security_group.workload.egress) == 1 &&
      alltrue([
        for rule in aws_security_group.workload.egress :
        rule.from_port == 443 &&
        rule.to_port == 443 &&
        rule.protocol == "tcp" &&
        length(rule.cidr_blocks) == 1 &&
        contains(rule.cidr_blocks, "10.40.10.0/24")
      ])
    )
    error_message = "The workload security group must permit only TCP 443 egress to the private subnet CIDR."
  }

  assert {
    condition     = length(aws_default_security_group.workload.ingress) == 0 && length(aws_default_security_group.workload.egress) == 0
    error_message = "The VPC default security group must remain closed with no ingress or egress rules."
  }

  assert {
    condition = (
      length(local.ssm_endpoint_ingress_rules) == 1 &&
      local.ssm_endpoint_ingress_rules[0].from_port == 443 &&
      local.ssm_endpoint_ingress_rules[0].to_port == 443 &&
      local.ssm_endpoint_ingress_rules[0].protocol == "tcp" &&
      length(local.ssm_endpoint_ingress_rules[0].cidr_blocks) == 0 &&
      length(local.ssm_endpoint_ingress_rules[0].security_groups) == 1 &&
      length(aws_security_group.ssm_endpoints[0].egress) == 0
    )
    error_message = "The SSM endpoint security group must accept TCP 443 only from the workload security group and allow zero outbound connections."
  }

  assert {
    condition = (
      length(aws_vpc_endpoint.ssm) == 3 &&
      alltrue([
        for svc, ep in aws_vpc_endpoint.ssm :
        ep.vpc_endpoint_type == "Interface" &&
        ep.private_dns_enabled == true &&
        endswith(ep.service_name, ".${svc}")
      ])
    )
    error_message = "All three Systems Manager Session Manager Interface VPC Endpoints (ssm, ssmmessages, ec2messages) must be planned with private DNS enabled."
  }

  assert {
    condition     = strcontains(data.aws_iam_policy_document.ssm_vpc_endpoint[0].json, "aws:PrincipalAccount")
    error_message = "The SSM VPC endpoint policy must restrict usage to principals in the workload AWS account."
  }

  assert {
    condition = (
      aws_instance.workload.iam_instance_profile == "aegis-workload-node-profile" &&
      contains(output.ssm_allowed_iam_actions, "ssm:UpdateInstanceInformation") &&
      !contains(output.ssm_allowed_iam_actions, "ssm:GetParameter") &&
      !contains(output.ssm_allowed_iam_actions, "ssm:GetParameters") &&
      !contains(output.ssm_allowed_iam_actions, "kms:Decrypt")
    )
    error_message = "The workload node must attach the least-privilege SSM instance profile and omit Parameter Store or KMS decrypt permissions."
  }
}

run "plan_isolated_mode_when_ssm_admin_disabled" {
  command = plan

  variables {
    enable_ssm_private_admin = false
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0 && length(aws_security_group.workload.egress) == 0
    error_message = "Disabling PrivateLink SSM administration must revert the workload security group to zero egress rules."
  }

  assert {
    condition     = length(aws_vpc_endpoint.ssm) == 0 && length(aws_iam_role.workload_node) == 0 && length(aws_iam_instance_profile.workload_node) == 0 && output.instance_profile_name == null
    error_message = "Disabling PrivateLink SSM administration must omit VPC endpoints and the EC2 instance profile."
  }
}
