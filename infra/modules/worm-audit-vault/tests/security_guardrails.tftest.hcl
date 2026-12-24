provider "aws" {
  profile = "sec-account"
  region  = "us-east-1"
}

run "reject_short_worm_retention" {
  command = plan

  variables {
    bucket_name         = "aegis-audit-worm-short-test"
    workload_account_id = "111111111111"
    retention_days      = 7
  }

  expect_failures = [
    var.retention_days,
  ]
}

run "reject_invalid_workload_account_id" {
  command = plan

  variables {
    bucket_name         = "aegis-audit-worm-acct-test"
    workload_account_id = "invalid-acct"
    retention_days      = 90
  }

  expect_failures = [
    var.workload_account_id,
  ]
}

run "reject_same_account_deployment" {
  command = plan

  variables {
    bucket_name         = "aegis-audit-worm-sameacct-test"
    workload_account_id = "222222222222"
    retention_days      = 90
  }

  expect_failures = [
    aws_kms_key.audit,
  ]
}

run "provision_isolated_worm_vault" {
  command = apply

  variables {
    bucket_name         = "aegis-audit-worm-222222222222"
    workload_account_id = "111111111111"
    retention_days      = 90
    object_lock_mode    = "COMPLIANCE"
  }

  assert {
    condition     = output.audit_account_id == "222222222222"
    error_message = "Audit vault must be provisioned inside account 222222222222."
  }

  assert {
    condition     = aws_s3_bucket.worm.object_lock_enabled == true
    error_message = "S3 Object Lock (WORM) must be enabled on the forensic vault."
  }

  assert {
    condition     = aws_kms_key.audit.enable_key_rotation == true
    error_message = "Audit KMS CMK automatic rotation must be enabled."
  }

  assert {
    condition     = strcontains(aws_s3_bucket_policy.worm.policy, "DenyObjectDeletionForForensicIntegrity")
    error_message = "Bucket policy must explicitly deny object deletion."
  }

  assert {
    condition     = strcontains(aws_kms_key.audit.policy, "AllowWorkloadEncryptOnlyWithConfusedDeputyGuard") && strcontains(aws_kms_key.audit.policy, "AllowBedrockInvocationLoggingEncryptOnly")
    error_message = "KMS key policy must enforce encrypt-only access with Confused Deputy guard for workload and Bedrock Invocation Logging."
  }

  assert {
    condition     = strcontains(aws_s3_bucket_policy.worm.policy, "bedrock-invocations/*") && strcontains(aws_s3_bucket_policy.worm.policy, "logging.bedrock.amazonaws.com")
    error_message = "WORM bucket policy must enforce KMS-encrypted append-only retention for Bedrock Model Invocation Logs."
  }
}
