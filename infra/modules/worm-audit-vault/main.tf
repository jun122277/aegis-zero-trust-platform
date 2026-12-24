data "aws_caller_identity" "audit" {}
data "aws_region" "current" {}

locals {
  default_tags = merge(
    {
      ManagedBy          = "terraform"
      Platform           = "aegis-zero-trust-platform"
      SecurityTier       = "tier-0-audit-worm"
      DataClassification = "forensic-immutable"
    },
    var.tags
  )
}

# AWS KMS Key Policy requires Resource = ["*"] to reference the CMK itself.
# trivy:ignore:AVD-AWS-0057
data "aws_iam_policy_document" "audit_kms" {
  statement {
    sid    = "EnableAuditAccountKeyAdministration"
    effect = "Allow"
    actions = [
      "kms:CreateGrant",
      "kms:CreateAlias",
      "kms:DeleteAlias",
      "kms:DescribeKey",
      "kms:DisableKey",
      "kms:EnableKey",
      "kms:EnableKeyRotation",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListAliases",
      "kms:ListGrants",
      "kms:ListKeyPolicies",
      "kms:ListResourceTags",
      "kms:PutKeyPolicy",
      "kms:RevokeGrant",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:UpdateAlias",
      "kms:UpdateKeyDescription",
      "kms:Decrypt",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
    ]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.audit.account_id}:root"]
    }
  }

  # Asymmetric append-only encryption: Workload account can encrypt & generate data keys
  # via S3, but CANNOT call kms:Decrypt to read historical forensic evidence.
  statement {
    sid    = "AllowWorkloadEncryptOnlyWithConfusedDeputyGuard"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.workload_account_id}:root"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${data.aws_region.current.name}.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.workload_account_id]
    }
  }

  # AWS AIP-C01 Domain 3.3: CloudTrail omits prompt/completion bodies, so Amazon Bedrock
  # Model Invocation Logging ships full payloads encrypt-only with Confused Deputy guard.
  statement {
    sid    = "AllowBedrockInvocationLoggingEncryptOnly"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logging.bedrock.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.workload_account_id]
    }
  }
}

resource "aws_kms_key" "audit" {
  description             = "CMK for Aegis cross-account WORM forensic snapshots and audit logs"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.audit_kms.json
  tags                    = local.default_tags

  lifecycle {
    precondition {
      condition     = var.workload_account_id != data.aws_caller_identity.audit.account_id
      error_message = "Security Audit vault must reside in a separate AWS account from the workload account."
    }
  }
}

resource "aws_kms_alias" "audit" {
  name          = "alias/${var.bucket_name}"
  target_key_id = aws_kms_key.audit.key_id
}

# Creating an S3 bucket with object_lock_enabled = true permanently enables
# S3 Versioning at the storage layer (PutBucketVersioning is redundant and
# triggers 409 InvalidBucketState on strict Object Lock state machines).
resource "aws_s3_bucket" "worm" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  tags                = local.default_tags
}

resource "aws_s3_bucket_ownership_controls" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "worm" {
  bucket                  = aws_s3_bucket.worm.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.audit.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    default_retention {
      mode = var.object_lock_mode
      days = var.retention_days
    }
  }
}

data "aws_iam_policy_document" "worm_bucket_policy" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.worm.arn,
      "${aws_s3_bucket.worm.arn}/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid    = "DenyObjectDeletionForForensicIntegrity"
    effect = "Deny"
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:BypassGovernanceRetention",
    ]
    resources = ["${aws_s3_bucket.worm.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }

  statement {
    sid     = "DenyUnencryptedOrWrongKmsKeyUploads"
    effect  = "Deny"
    actions = ["s3:PutObject"]
    resources = [
      "${aws_s3_bucket.worm.arn}/forensics/*",
      "${aws_s3_bucket.worm.arn}/audit-logs/*",
      "${aws_s3_bucket.worm.arn}/bedrock-invocations/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  statement {
    sid     = "AllowWorkloadAppendOnlyEvidenceUpload"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "${aws_s3_bucket.worm.arn}/forensics/*",
      "${aws_s3_bucket.worm.arn}/audit-logs/*",
      "${aws_s3_bucket.worm.arn}/bedrock-invocations/*",
    ]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.workload_account_id}:root"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  statement {
    sid       = "AllowBedrockInvocationLoggingAppendOnly"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.worm.arn}/bedrock-invocations/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.bedrock.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.workload_account_id]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }
}

resource "aws_s3_bucket_policy" "worm" {
  bucket = aws_s3_bucket.worm.id
  policy = data.aws_iam_policy_document.worm_bucket_policy.json

  depends_on = [
    aws_s3_bucket_public_access_block.worm,
    aws_s3_bucket_ownership_controls.worm,
  ]
}
