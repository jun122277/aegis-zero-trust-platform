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
    var.workload_security_group_id,
    var.default_security_group_id,
  ]

  ssm_channel_actions = [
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

  ssm_allowed_actions = concat(["ssm:UpdateInstanceInformation"], local.ssm_channel_actions)

  valid_ssm_vpce_contract = (
    length(var.ssm_vpc_endpoint_ids) == 3 &&
    alltrue([
      for svc in ["ssm", "ssmmessages", "ec2messages"] :
      contains(keys(var.ssm_vpc_endpoint_ids), svc) ? can(regex("^vpce-[a-f0-9]+$", var.ssm_vpc_endpoint_ids[svc])) : false
    ])
  )
}

# ---------------------------------------------------------------------------
# Least-Privilege EC2 Session Manager Role (Omits ssm:GetParameter* Secret Access)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "workload_ec2_assume_role" {
  count = var.enable_ssm_private_admin ? 1 : 0

  statement {
    sid     = "AllowEc2ServiceAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "workload_node" {
  count = var.enable_ssm_private_admin ? 1 : 0

  name                 = "${var.name_prefix}-node-role"
  description          = "Least-privilege workload node role restricted to PrivateLink SSM Session Manager channels."
  assume_role_policy   = data.aws_iam_policy_document.workload_ec2_assume_role[0].json
  permissions_boundary = var.instance_role_permissions_boundary_arn

  tags = local.common_tags
}

# AWS ssmmessages and ec2messages control/data channel verbs do not support
# resource ARNs; calls are constrained to the VPC's interface endpoints via aws:SourceVpce.
# trivy:ignore:AVD-AWS-0057
data "aws_iam_policy_document" "workload_ssm_session" {
  count = var.enable_ssm_private_admin ? 1 : 0

  statement {
    sid     = "AllowScopedSsmInstanceRegistrationViaVpce"
    effect  = "Allow"
    actions = ["ssm:UpdateInstanceInformation"]
    resources = [
      "arn:aws:ec2:${local.region_name}:${local.account_id}:instance/*",
      "arn:aws:ssm:${local.region_name}:${local.account_id}:managed-instance/*",
    ]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceVpce"
      values   = [lookup(var.ssm_vpc_endpoint_ids, "ssm", "vpce-unset")]
    }
  }

  statement {
    sid       = "AllowSessionManagerChannelsViaVpceOnly"
    effect    = "Allow"
    actions   = local.ssm_channel_actions
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceVpce"
      values = [
        lookup(var.ssm_vpc_endpoint_ids, "ssmmessages", "vpce-unset"),
        lookup(var.ssm_vpc_endpoint_ids, "ec2messages", "vpce-unset"),
      ]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region_name]
    }
  }
}

resource "aws_iam_policy" "workload_ssm_session" {
  count = var.enable_ssm_private_admin ? 1 : 0

  name        = "${var.name_prefix}-ssm-session-only"
  description = "Custom Session Manager channel policy without Parameter Store or S3 read access, bound to VPC endpoints."
  policy      = data.aws_iam_policy_document.workload_ssm_session[0].json

  lifecycle {
    precondition {
      condition     = local.valid_ssm_vpce_contract
      error_message = "When enable_ssm_private_admin is true, ssm_vpc_endpoint_ids must supply valid vpce-* IDs for ssm, ssmmessages, and ec2messages."
    }
  }

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "workload_ssm_session" {
  count = var.enable_ssm_private_admin ? 1 : 0

  role       = aws_iam_role.workload_node[0].name
  policy_arn = aws_iam_policy.workload_ssm_session[0].arn
}

resource "aws_iam_instance_profile" "workload_node" {
  count = var.enable_ssm_private_admin ? 1 : 0

  name = "${var.name_prefix}-node-profile"
  role = aws_iam_role.workload_node[0].name

  tags = local.common_tags
}

resource "aws_network_interface" "workload" {
  subnet_id       = var.private_subnet_id
  security_groups = local.workload_security_group_ids
  description     = "Private primary interface for the isolated workload instance."

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-primary-eni"
  })
}

resource "aws_instance" "workload" {
  ami                  = var.instance_ami_id
  instance_type        = var.instance_type
  iam_instance_profile = var.enable_ssm_private_admin ? aws_iam_instance_profile.workload_node[0].name : null

  network_interface {
    network_interface_id  = aws_network_interface.workload.id
    device_index          = 0
    delete_on_termination = false
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = var.metadata_http_tokens
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gib
    encrypted             = true
    delete_on_termination = true
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-node-01"
  })
}
