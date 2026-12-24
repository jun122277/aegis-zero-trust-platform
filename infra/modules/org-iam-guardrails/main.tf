data "aws_caller_identity" "current" {}

locals {
  account_id    = data.aws_caller_identity.current.account_id
  boundary_name = "${var.name_prefix}-permissions-boundary"
  # Deterministically compute ARN to prevent self-referential cycle inside the boundary policy document.
  boundary_policy_arn = "arn:aws:iam::${local.account_id}:policy/${local.boundary_name}"
  manage_scp          = var.bootstrap_organization || var.organization_target_id != null

  default_tags = merge(
    {
      ManagedBy    = "terraform"
      Platform     = "aegis-zero-trust-platform"
      SecurityTier = "tier-0-iam-guardrails"
    },
    var.tags
  )
}

# ---------------------------------------------------------------------------
# 1. Service Control Policy (SCP): Defense-Impairment, Root & Region Guardrails
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "workload_scp" {
  statement {
    sid    = "DenyDisablingSecurityAndAuditControls"
    effect = "Deny"
    actions = [
      "bedrock:DeleteGuardrail",
      "bedrock:DeleteModelInvocationLoggingConfiguration",
      "bedrock:PutModelInvocationLoggingConfiguration",
      "cloudtrail:DeleteTrail",
      "cloudtrail:StopLogging",
      "cloudtrail:UpdateTrail",
      "config:DeleteConfigurationRecorder",
      "config:StopConfigurationRecorder",
      "guardduty:DeleteDetector",
      "guardduty:DisassociateFromAdministratorAccount",
      "guardduty:DisassociateFromMasterAccount",
      "s3:PutAccountPublicAccessBlock",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "DenyRootUserOperationalActions"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]

    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:root"]
    }
  }

  # Exclude global AWS control-plane services (IAM, STS, Organizations, Route53)
  # so regional restriction does not break global authentication endpoints in us-east-1.
  statement {
    sid    = "DenyOperationsOutsideApprovedRegions"
    effect = "Deny"
    not_actions = [
      "cloudfront:*",
      "iam:*",
      "organizations:*",
      "route53:*",
      "sts:*",
      "support:*",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }
}

resource "aws_organizations_organization" "this" {
  count       = var.bootstrap_organization ? 1 : 0
  feature_set = "ALL"
}

resource "aws_organizations_policy" "workload_scp" {
  count       = local.manage_scp ? 1 : 0
  name        = "${var.name_prefix}-preventive-guardrails"
  description = "Preventive SCP blocking audit tampering, root usage, and unapproved AWS regions."
  type        = "SERVICE_CONTROL_POLICY"
  content     = data.aws_iam_policy_document.workload_scp.json
  tags        = local.default_tags

  lifecycle {
    postcondition {
      condition     = length(self.content) <= 5120
      error_message = "AWS Organizations SCP content exceeds the strict 5,120-byte AWS service limit."
    }
  }

  depends_on = [aws_organizations_organization.this]
}

resource "aws_organizations_policy_attachment" "workload_scp" {
  count     = local.manage_scp ? 1 : 0
  policy_id = aws_organizations_policy.workload_scp[0].id
  target_id = var.bootstrap_organization ? aws_organizations_organization.this[0].roots[0].id : var.organization_target_id
}

# ---------------------------------------------------------------------------
# 2. Anti-Escalation IAM Permissions Boundary
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "workload_boundary" {
  statement {
    sid    = "AllowScopedWorkloadAndForensicOperations"
    effect = "Allow"
    actions = [
      "bedrock:ApplyGuardrail",
      "bedrock:Converse",
      "bedrock:ConverseStream",
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
      "bedrock:Rerank",
      "bedrock:Retrieve",
      "bedrock:RetrieveAndGenerate",
      "s3:GetObject",
      "s3:PutObject",
      "s3:ListBucket",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:DescribeKey",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "ssm:GetParameter",
      "ssm:GetParametersByPath",
      "iam:GetRole",
      "iam:GetPolicy",
      "iam:PassRole",
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:TagRole",
    ]
    resources = [
      "arn:aws:bedrock:*:${local.account_id}:application-inference-profile/*",
      "arn:aws:bedrock:*:${local.account_id}:guardrail/*",
      "arn:aws:bedrock:*:${local.account_id}:knowledge-base/*",
      "arn:aws:bedrock:*::foundation-model/amazon.rerank-*",
      "arn:aws:s3:::aegis-*",
      "arn:aws:s3:::aegis-*/*",
      var.forensic_worm_bucket_arn,
      "${var.forensic_worm_bucket_arn}/*",
      var.forensic_kms_key_arn,
      "arn:aws:kms:*:${local.account_id}:key/*",
      "arn:aws:logs:*:${local.account_id}:log-group:/aegis/*",
      "arn:aws:ssm:*:${local.account_id}:parameter/aegis/*",
      "arn:aws:iam::${local.account_id}:role/${var.name_prefix}-*",
    ]
  }

  statement {
    sid    = "DenyBedrockGuardrailAndCostTampering"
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

  statement {
    sid    = "DenyPermissionsBoundaryTampering"
    effect = "Deny"
    actions = [
      "iam:CreatePolicyVersion",
      "iam:DeletePolicy",
      "iam:DeletePolicyVersion",
      "iam:SetDefaultPolicyVersion",
    ]
    resources = [local.boundary_policy_arn]
  }

  statement {
    sid    = "DenyRemovingOrReplacingRoleBoundary"
    effect = "Deny"
    actions = [
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/*"]

    condition {
      test     = "StringNotEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_policy_arn]
    }
  }

  statement {
    sid       = "DenyCreatingUnboundedIamRoles"
    effect    = "Deny"
    actions   = ["iam:CreateRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/*"]

    condition {
      test     = "StringNotEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_policy_arn]
    }
  }
}

resource "aws_iam_policy" "workload_boundary" {
  name        = local.boundary_name
  description = "Maximum permission ceiling preventing IAM privilege escalation in workload account."
  policy      = data.aws_iam_policy_document.workload_boundary.json
  tags        = local.default_tags
}

# ---------------------------------------------------------------------------
# 3. GitHub Actions OIDC Provider & Least-Privilege Federated Role
# ---------------------------------------------------------------------------
resource "aws_iam_openid_connect_provider" "github_actions" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
  tags = local.default_tags
}

data "aws_iam_policy_document" "github_oidc_trust" {
  statement {
    sid     = "AllowPinnedGitHubActionsOidcSubjectsOnly"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github_actions.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Exact StringEquals (never StringLike with '*') blocks unreviewed branch/fork assumption.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = var.allowed_oidc_subjects
    }
  }
}

resource "aws_iam_role" "github_oidc_deployer" {
  name                 = "${var.name_prefix}-github-oidc-role"
  description          = "Keyless GitHub Actions OIDC role constrained by anti-escalation permissions boundary."
  assume_role_policy   = data.aws_iam_policy_document.github_oidc_trust.json
  permissions_boundary = aws_iam_policy.workload_boundary.arn
  max_session_duration = 3600
  tags                 = local.default_tags
}

data "aws_iam_policy_document" "forensic_evidence_shipper" {
  statement {
    sid     = "AllowAppendOnlyForensicEvidenceToAuditWorm"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "${var.forensic_worm_bucket_arn}/forensics/*",
      "${var.forensic_worm_bucket_arn}/audit-logs/*",
    ]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  statement {
    sid    = "AllowEncryptOnlyWithAuditKmsKey"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:DescribeKey",
    ]
    resources = [var.forensic_kms_key_arn]
  }
}

resource "aws_iam_policy" "forensic_evidence_shipper" {
  name        = "${var.name_prefix}-forensic-worm-shipper"
  description = "Least-privilege append-only policy shipping container forensic evidence to security-audit WORM."
  policy      = data.aws_iam_policy_document.forensic_evidence_shipper.json
  tags        = local.default_tags
}

resource "aws_iam_role_policy_attachment" "oidc_forensic_shipper" {
  role       = aws_iam_role.github_oidc_deployer.name
  policy_arn = aws_iam_policy.forensic_evidence_shipper.arn
}
