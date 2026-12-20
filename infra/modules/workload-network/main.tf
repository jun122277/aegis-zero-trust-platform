data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  region_name = data.aws_region.current.name

  common_tags = merge(
    {
      ManagedBy    = "terraform"
      Platform     = "aegis-zero-trust-platform"
      SecurityTier = "workload-foundation"
    },
    var.tags
  )

  workload_security_group_ids = [
    aws_security_group.workload.id,
    aws_default_security_group.workload.id,
  ]

  vpc_prefix_length            = tonumber(split("/", var.vpc_cidr_block)[1])
  normalized_vpc_cidr          = cidrsubnet(var.vpc_cidr_block, 0, 0)
  effective_https_egress_cidrs = var.enable_ssm_private_admin ? coalesce(var.allowed_https_egress_cidrs, [var.private_subnet_cidr_block]) : []

  egress_cidrs_within_vpc = alltrue([
    for cidr in local.effective_https_egress_cidrs :
    tonumber(split("/", cidr)[1]) >= local.vpc_prefix_length ? (
      cidrsubnet("${cidrhost(cidr, 0)}/${local.vpc_prefix_length}", 0, 0) == local.normalized_vpc_cidr
    ) : false
  ])

  ssm_allowed_actions = [
    "ssm:UpdateInstanceInformation",
    "ssmmessages:CreateControlChannel",
    "ssmmessages:CreateDataChannel",
    "ssmmessages:OpenControlChannel",
    "ssmmessages:OpenDataChannel",
    "ec2messages:AcknowledgeMessage",
    "ec2messages:DeleteMessage",
    "ec2messages:FailMessage",
    "ec2messages:GetEndpoint",
    "ec2messages:GetMessages",
    "ec2messages:SendReply",
  ]

  ssm_endpoint_ingress_rules = var.enable_ssm_private_admin ? [
    {
      description      = "Allow HTTPS from workload security group to SSM interface endpoints."
      from_port        = 443
      to_port          = 443
      protocol         = "tcp"
      cidr_blocks      = []
      ipv6_cidr_blocks = []
      prefix_list_ids  = []
      security_groups  = [aws_security_group.workload.id]
      self             = false
    }
  ] : []

  base_ssm_contract_parameters = {
    vpc_id                     = aws_vpc.workload.id
    private_subnet_id          = aws_subnet.private.id
    workload_security_group_id = aws_security_group.workload.id
    default_security_group_id  = aws_default_security_group.workload.id
  }

  vpce_ssm_contract_parameters = var.enable_ssm_private_admin ? {
    vpce_ssm_id         = aws_vpc_endpoint.ssm["ssm"].id
    vpce_ssmmessages_id = aws_vpc_endpoint.ssm["ssmmessages"].id
    vpce_ec2messages_id = aws_vpc_endpoint.ssm["ec2messages"].id
  } : {}

  ssm_contract_parameters = merge(
    local.base_ssm_contract_parameters,
    local.vpce_ssm_contract_parameters
  )
}

resource "aws_vpc" "workload" {
  cidr_block           = var.vpc_cidr_block
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-vpc"
  })
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.workload.id
  cidr_block              = var.private_subnet_cidr_block
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private-a"
    Tier = "private"
  })
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.workload.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private"
  })
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

resource "aws_security_group" "workload" {
  name                   = "${var.name_prefix}-workload"
  description            = "Deny all inbound traffic and permit only scoped HTTPS egress to VPC interface endpoints."
  vpc_id                 = aws_vpc.workload.id
  revoke_rules_on_delete = true

  ingress = []
  egress = var.enable_ssm_private_admin ? [
    {
      description      = "Allow HTTPS egress only to PrivateLink SSM interface endpoints inside the VPC."
      from_port        = 443
      to_port          = 443
      protocol         = "tcp"
      cidr_blocks      = local.effective_https_egress_cidrs
      ipv6_cidr_blocks = []
      prefix_list_ids  = []
      security_groups  = []
      self             = false
    }
  ] : []

  lifecycle {
    precondition {
      condition     = local.egress_cidrs_within_vpc
      error_message = "Workload HTTPS egress CIDRs must remain strictly within the isolated Workload VPC CIDR block."
    }
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-workload"
  })
}

resource "aws_default_security_group" "workload" {
  vpc_id = aws_vpc.workload.id

  ingress = []
  egress  = []
}

# ---------------------------------------------------------------------------
# PrivateLink SSM Administration Path (Zero IGW / NAT / Inbound Ports)
# ---------------------------------------------------------------------------
resource "aws_security_group" "ssm_endpoints" {
  count = var.enable_ssm_private_admin ? 1 : 0

  name                   = "${var.name_prefix}-ssm-endpoints"
  description            = "Accept HTTPS only from workload instances for PrivateLink SSM Session Manager."
  vpc_id                 = aws_vpc.workload.id
  revoke_rules_on_delete = true

  ingress = local.ssm_endpoint_ingress_rules
  egress  = []

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-ssm-endpoints"
  })
}

# AWS VPC Endpoint Policies and SSM/EC2 messages channel verbs do not support
# resource-level ARNs; access is bounded to this AWS account via aws:PrincipalAccount.
# trivy:ignore:AVD-AWS-0057
data "aws_iam_policy_document" "ssm_vpc_endpoint" {
  count = var.enable_ssm_private_admin && var.attach_vpc_endpoint_policy ? 1 : 0

  statement {
    sid       = "AllowOnlySameAccountSessionManagerChannels"
    effect    = "Allow"
    actions   = local.ssm_allowed_actions
    resources = ["*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_vpc_endpoint" "ssm" {
  for_each = var.enable_ssm_private_admin ? var.ssm_endpoint_services : toset([])

  vpc_id              = aws_vpc.workload.id
  service_name        = "com.amazonaws.${local.region_name}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.private.id]
  security_group_ids  = [aws_security_group.ssm_endpoints[0].id]
  private_dns_enabled = var.ssm_endpoints_private_dns_enabled
  policy              = var.attach_vpc_endpoint_policy ? data.aws_iam_policy_document.ssm_vpc_endpoint[0].json : null

  tags = merge(local.common_tags, {
    Name       = "${var.name_prefix}-vpce-${each.value}"
    SSMService = each.value
  })
}

# ---------------------------------------------------------------------------
# AWS DOP-C02 Cross-State Loose-Coupling Contract (SSM Parameter Store)
# ---------------------------------------------------------------------------
resource "aws_ssm_parameter" "network_contract" {
  for_each = local.ssm_contract_parameters

  name        = "${var.ssm_contract_prefix}/${each.key}"
  description = "Aegis workload-network cross-state contract attribute (${each.key})."
  type        = "String"
  tier        = "Standard"
  value       = each.value

  tags = merge(local.common_tags, {
    Contract      = "ADR-0004"
    ContractField = each.key
  })
}
