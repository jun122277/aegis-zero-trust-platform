data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  region_name = data.aws_region.current.name

  pinned_guardrail_identifier = "${var.guardrail_arn}:${var.guardrail_version}"
  worm_bucket_name            = trimprefix(var.invocation_log_worm_bucket_arn, "arn:aws:s3:::")
  audit_kms_account_id        = split(":", var.invocation_log_kms_key_arn)[4]

  common_tags = merge(
    {
      ManagedBy    = "terraform"
      Platform     = "aegis-zero-trust-platform"
      SecurityTier = "genai-bedrock-governance"
    },
    var.tags
  )

  bedrock_data_plane_actions = [
    "bedrock:ApplyGuardrail",
    "bedrock:Converse",
    "bedrock:ConverseStream",
    "bedrock:InvokeAgent",
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
    "bedrock:Rerank",
    "bedrock:Retrieve",
    "bedrock:RetrieveAndGenerate",
  ]

  bedrock_endpoint_ingress_rules = var.enable_bedrock_privatelink ? [
    {
      description      = "Allow HTTPS from workload security group to Bedrock data-plane interface endpoints."
      from_port        = 443
      to_port          = 443
      protocol         = "tcp"
      cidr_blocks      = []
      ipv6_cidr_blocks = []
      prefix_list_ids  = []
      security_groups  = [var.workload_security_group_id]
      self             = false
    }
  ] : []

  base_governance_parameters = {
    triage_role_arn                   = aws_iam_role.triage_runtime.arn
    invocation_logging_role_arn       = aws_iam_role.invocation_logging.arn
    application_inference_profile_arn = var.application_inference_profile_arn
    guardrail_identifier              = local.pinned_guardrail_identifier
    knowledge_base_arn                = var.knowledge_base_arn
    invocation_log_worm_uri           = "s3://${local.worm_bucket_name}/bedrock-invocations/"
  }

  vpce_governance_parameters = var.enable_bedrock_privatelink ? {
    vpce_bedrock_runtime_id       = aws_vpc_endpoint.bedrock_data_plane["bedrock-runtime"].id
    vpce_bedrock_agent_runtime_id = aws_vpc_endpoint.bedrock_data_plane["bedrock-agent-runtime"].id
  } : {}

  ssm_governance_parameters = merge(
    local.base_governance_parameters,
    local.vpce_governance_parameters
  )
}

# ---------------------------------------------------------------------------
# 1. Bedrock 4-Plane PrivateLink Separation: Data-Plane Only Runtime Tier
#    Exposes bedrock-runtime & bedrock-agent-runtime; blocks bedrock & bedrock-agent
# ---------------------------------------------------------------------------
resource "aws_security_group" "bedrock_endpoints" {
  count = var.enable_bedrock_privatelink ? 1 : 0

  name                   = "${var.name_prefix}-bedrock-endpoints"
  description            = "Accept HTTPS only from workload instances for Bedrock data-plane PrivateLink endpoints."
  vpc_id                 = var.vpc_id
  revoke_rules_on_delete = true

  ingress = local.bedrock_endpoint_ingress_rules
  egress  = []

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-bedrock-endpoints"
  })
}

# AWS VPC Endpoint Policies evaluate across endpoint requests and bind usage to
# this account via aws:PrincipalAccount while excluding control-plane verbs.
# trivy:ignore:AVD-AWS-0057
data "aws_iam_policy_document" "bedrock_vpc_endpoint" {
  count = var.enable_bedrock_privatelink && var.attach_vpc_endpoint_policy ? 1 : 0

  statement {
    sid       = "AllowSameAccountBedrockDataPlaneOnly"
    effect    = "Allow"
    actions   = local.bedrock_data_plane_actions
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

resource "aws_vpc_endpoint" "bedrock_data_plane" {
  for_each = var.enable_bedrock_privatelink ? var.bedrock_runtime_endpoint_services : toset([])

  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${local.region_name}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [var.private_subnet_id]
  security_group_ids  = [aws_security_group.bedrock_endpoints[0].id]
  private_dns_enabled = var.bedrock_endpoints_private_dns_enabled
  policy              = var.attach_vpc_endpoint_policy ? data.aws_iam_policy_document.bedrock_vpc_endpoint[0].json : null

  tags = merge(local.common_tags, {
    Name           = "${var.name_prefix}-vpce-${each.value}"
    BedrockService = each.value
    Plane          = "data-plane"
  })
}

# ---------------------------------------------------------------------------
# 2. Bedrock Incident Triage Runtime IAM Role (AIP-C01 Domain 3 & Domain 4)
#    Enforces Application Inference Profile, pinned Guardrail version, and VPCE
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "triage_assume_role" {
  statement {
    sid     = "AllowWorkloadTasksAssumeBedrockTriageRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com", "ec2.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "triage_runtime" {
  name                 = "${var.name_prefix}-triage-runtime-role"
  description          = "Least-privilege Bedrock triage role pinned to an Application Inference Profile and immutable Guardrail version."
  assume_role_policy   = data.aws_iam_policy_document.triage_assume_role.json
  permissions_boundary = var.permissions_boundary_arn
  max_session_duration = 3600
  tags                 = local.common_tags
}

data "aws_iam_policy_document" "triage_runtime" {
  statement {
    sid    = "AllowPinnedInferenceProfileWithMandatoryGuardrail"
    effect = "Allow"
    actions = [
      "bedrock:Converse",
      "bedrock:ConverseStream",
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
    ]
    resources = [var.application_inference_profile_arn]

    condition {
      test     = "StringEquals"
      variable = "bedrock:GuardrailIdentifier"
      values   = [local.pinned_guardrail_identifier]
    }

    dynamic "condition" {
      for_each = var.enable_bedrock_privatelink ? [1] : []
      content {
        test     = "StringEquals"
        variable = "aws:SourceVpce"
        values   = [aws_vpc_endpoint.bedrock_data_plane["bedrock-runtime"].id]
      }
    }
  }

  statement {
    sid       = "AllowPreInferencePiiGuardrailEvaluation"
    effect    = "Allow"
    actions   = ["bedrock:ApplyGuardrail"]
    resources = [var.guardrail_arn]

    dynamic "condition" {
      for_each = var.enable_bedrock_privatelink ? [1] : []
      content {
        test     = "StringEquals"
        variable = "aws:SourceVpce"
        values   = [aws_vpc_endpoint.bedrock_data_plane["bedrock-runtime"].id]
      }
    }
  }

  statement {
    sid    = "AllowScopedKnowledgeBaseRetrieveAndRerank"
    effect = "Allow"
    actions = [
      "bedrock:Rerank",
      "bedrock:Retrieve",
    ]
    resources = [
      var.knowledge_base_arn,
      "arn:aws:bedrock:${local.region_name}::foundation-model/amazon.rerank-v1:0",
    ]

    dynamic "condition" {
      for_each = var.enable_bedrock_privatelink ? [1] : []
      content {
        test     = "StringEquals"
        variable = "aws:SourceVpce"
        values   = [aws_vpc_endpoint.bedrock_data_plane["bedrock-agent-runtime"].id]
      }
    }
  }

  statement {
    sid    = "DenyControlPlaneGuardrailAndCostEscalation"
    effect = "Deny"
    actions = [
      "bedrock:CreateModelCustomizationJob",
      "bedrock:CreateProvisionedModelThroughput",
      "bedrock:DeleteGuardrail",
      "bedrock:DeleteModelInvocationLoggingConfiguration",
      "bedrock:PutModelInvocationLoggingConfiguration",
      "bedrock:UpdateGuardrail",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "triage_runtime" {
  name        = "${var.name_prefix}-triage-runtime-policy"
  description = "Enforces bedrock:GuardrailIdentifier, Application Inference Profile ARN, and PrivateLink aws:SourceVpce."
  policy      = data.aws_iam_policy_document.triage_runtime.json
  tags        = local.common_tags

  lifecycle {
    precondition {
      condition     = local.audit_kms_account_id != local.account_id
      error_message = "Bedrock Model Invocation Logging KMS CMK must reside in the separate security-audit AWS account."
    }
  }
}

resource "aws_iam_role_policy_attachment" "triage_runtime" {
  role       = aws_iam_role.triage_runtime.name
  policy_arn = aws_iam_policy.triage_runtime.arn
}

# ---------------------------------------------------------------------------
# 3. Bedrock Model Invocation Logging WORM Delivery Role (AIP-C01 Domain 3.3)
#    Captures full prompt/completion payloads omitted by AWS CloudTrail
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "invocation_logging_trust" {
  statement {
    sid     = "AllowBedrockServiceInvocationLoggingWithConfusedDeputyGuard"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:bedrock:${local.region_name}:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "invocation_logging" {
  name                 = "${var.name_prefix}-invocation-worm-logger"
  description          = "Confused-Deputy-protected Bedrock Model Invocation Logging role delivering encrypted payloads to WORM S3."
  assume_role_policy   = data.aws_iam_policy_document.invocation_logging_trust.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = local.common_tags
}

data "aws_iam_policy_document" "invocation_logging" {
  statement {
    sid       = "AllowAppendOnlyInvocationPayloadsToAuditWorm"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${var.invocation_log_worm_bucket_arn}/bedrock-invocations/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  statement {
    sid    = "AllowEncryptOnlyWithAuditAccountKmsKey"
    effect = "Allow"
    actions = [
      "kms:DescribeKey",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
    ]
    resources = [var.invocation_log_kms_key_arn]
  }
}

resource "aws_iam_policy" "invocation_logging" {
  name        = "${var.name_prefix}-invocation-worm-logger-policy"
  description = "Encrypt-only cross-account S3 Object Lock (WORM) delivery policy for Bedrock Model Invocation Logging."
  policy      = data.aws_iam_policy_document.invocation_logging.json
  tags        = local.common_tags
}

resource "aws_iam_role_policy_attachment" "invocation_logging" {
  role       = aws_iam_role.invocation_logging.name
  policy_arn = aws_iam_policy.invocation_logging.arn
}

# ---------------------------------------------------------------------------
# 4. SSM Parameter Store GenAI Governance Contract
# ---------------------------------------------------------------------------
resource "aws_ssm_parameter" "genai_contract" {
  for_each = local.ssm_governance_parameters

  name        = "${var.ssm_governance_prefix}/${each.key}"
  description = "Aegis GenAI Bedrock governance contract attribute (${each.key})."
  type        = "String"
  tier        = "Standard"
  value       = each.value

  tags = merge(local.common_tags, {
    Contract      = "ADR-0007"
    ContractField = each.key
  })
}
