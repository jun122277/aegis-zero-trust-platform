provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

variables {
  name_prefix               = "aegis-workload"
  availability_zone         = "us-east-1a"
  vpc_cidr_block            = "10.40.0.0/16"
  private_subnet_cidr_block = "10.40.10.0/24"
  ssm_contract_prefix       = "/aegis/workload/network"
}

# ---------------------------------------------------------------------------
# Negative guardrails: wildcard/external egress, invalid endpoints & bad SSM path
# ---------------------------------------------------------------------------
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

run "reject_non_hierarchical_ssm_contract_prefix" {
  command = plan

  variables {
    ssm_contract_prefix = "workload/network/"
  }

  expect_failures = [
    var.ssm_contract_prefix,
  ]
}

# ---------------------------------------------------------------------------
# Positive baseline: PrivateLink network perimeter + 7 SSM contract parameters
# ---------------------------------------------------------------------------
run "plan_private_network_and_ssm_parameter_contract" {
  command = plan

  assert {
    condition     = aws_subnet.private.map_public_ip_on_launch == false
    error_message = "The private subnet must not auto-assign public IPv4 addresses."
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0
    error_message = "The workload security group must maintain zero inbound rules."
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
    error_message = "All three Systems Manager Session Manager Interface VPC Endpoints must be planned with private DNS enabled."
  }

  assert {
    condition     = strcontains(data.aws_iam_policy_document.ssm_vpc_endpoint[0].json, "aws:PrincipalAccount")
    error_message = "The SSM VPC endpoint policy must restrict usage to principals in the workload AWS account."
  }

  assert {
    condition = (
      length(aws_ssm_parameter.network_contract) == 7 &&
      contains(output.ssm_contract_parameter_names, "/aegis/workload/network/vpc_id") &&
      contains(output.ssm_contract_parameter_names, "/aegis/workload/network/private_subnet_id") &&
      contains(output.ssm_contract_parameter_names, "/aegis/workload/network/vpce_ssm_id")
    )
    error_message = "workload-network must publish all 7 cross-state contract parameters to SSM Parameter Store."
  }
}

run "plan_isolated_network_when_ssm_admin_disabled" {
  command = plan

  variables {
    enable_ssm_private_admin = false
  }

  assert {
    condition     = length(aws_security_group.workload.ingress) == 0 && length(aws_security_group.workload.egress) == 0
    error_message = "Disabling PrivateLink SSM administration must revert the workload security group to zero egress rules."
  }

  assert {
    condition     = length(aws_vpc_endpoint.ssm) == 0 && length(aws_ssm_parameter.network_contract) == 4
    error_message = "Disabling PrivateLink SSM administration must omit VPC endpoints and publish only the 4 base network parameters."
  }
}
