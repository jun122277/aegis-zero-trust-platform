provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

variables {
  name_prefix       = "aegis-workload"
  github_repository = "jun122277/aegis-zero-trust-platform"
  allowed_oidc_subjects = [
    "repo:jun122277/aegis-zero-trust-platform:ref:refs/heads/main",
    "repo:jun122277/aegis-zero-trust-platform:environment:production",
  ]
  allowed_regions          = ["us-east-1", "ap-northeast-1"]
  forensic_worm_bucket_arn = "arn:aws:s3:::aegis-forensic-worm-222222222222"
  forensic_kms_key_arn     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
}

# ---------------------------------------------------------------------------
# Negative tests: dangerous inputs must be rejected at plan time.
# ---------------------------------------------------------------------------
run "reject_wildcard_oidc_subject" {
  command = plan

  variables {
    allowed_oidc_subjects = ["repo:jun122277/aegis-zero-trust-platform:*"]
  }

  expect_failures = [
    var.allowed_oidc_subjects,
  ]
}

run "reject_foreign_repository_oidc_subject" {
  command = plan

  variables {
    allowed_oidc_subjects = ["repo:untrusted-fork/aegis-zero-trust-platform:ref:refs/heads/main"]
  }

  expect_failures = [
    var.allowed_oidc_subjects,
  ]
}

run "reject_wildcard_allowed_region" {
  command = plan

  variables {
    allowed_regions = ["us-*"]
  }

  expect_failures = [
    var.allowed_regions,
  ]
}

# ---------------------------------------------------------------------------
# SCP: policy content and target wiring are verified here; CI separately applies it
# to a LocalStack Organizations member account and exercises IAM enforcement.
# ---------------------------------------------------------------------------
run "plan_scp_attachment_to_organization_root" {
  command = plan

  variables {
    bootstrap_organization = true
  }

  assert {
    condition     = output.scp_byte_length > 0 && output.scp_byte_length <= 5120
    error_message = "SCP policy size must remain within the AWS 5,120-byte hard quota."
  }

  assert {
    condition     = length(aws_organizations_policy.workload_scp) == 1 && length(aws_organizations_policy_attachment.workload_scp) == 1
    error_message = "Guardrail SCP must be planned and attached to the Organization root."
  }

  assert {
    condition     = strcontains(output.scp_policy_json, "DenyDisablingSecurityAndAuditControls") && strcontains(output.scp_policy_json, "bedrock:DeleteModelInvocationLoggingConfiguration") && strcontains(output.scp_policy_json, "bedrock:DeleteGuardrail")
    error_message = "SCP must deny disabling CloudTrail, GuardDuty, Config, S3 Public Access Block, Bedrock Guardrails, and Model Invocation Logging."
  }

  assert {
    condition     = strcontains(output.scp_policy_json, "DenyRootUserOperationalActions") && strcontains(output.scp_policy_json, "DenyOperationsOutsideApprovedRegions")
    error_message = "SCP must deny root user actions and operations outside approved regions."
  }
}

# ---------------------------------------------------------------------------
# IAM / OIDC / Permissions Boundary: provisioned end-to-end on LocalStack.
# ---------------------------------------------------------------------------
run "provision_oidc_role_and_permissions_boundary" {
  command = apply

  variables {
    bootstrap_organization = false
  }

  assert {
    condition     = output.scp_policy_id == null
    error_message = "SCP must not be managed when no Organization target is provided."
  }

  assert {
    condition     = aws_iam_role.github_oidc_deployer.permissions_boundary == aws_iam_policy.workload_boundary.arn
    error_message = "GitHub OIDC deployer role must carry the anti-escalation permissions boundary."
  }

  assert {
    condition     = strcontains(aws_iam_role.github_oidc_deployer.assume_role_policy, "repo:jun122277/aegis-zero-trust-platform:ref:refs/heads/main") && !strcontains(aws_iam_role.github_oidc_deployer.assume_role_policy, ":*")
    error_message = "OIDC trust policy must pin exact subjects and never contain wildcard subjects."
  }

  assert {
    condition     = strcontains(aws_iam_policy.workload_boundary.policy, "DenyCreatingUnboundedIamRoles") && strcontains(aws_iam_policy.workload_boundary.policy, "DenyRemovingOrReplacingRoleBoundary") && strcontains(aws_iam_policy.workload_boundary.policy, "DenyBedrockGuardrailAndCostTampering")
    error_message = "Permissions boundary must block unbounded role creation, boundary removal, and Bedrock guardrail/logging/PT tampering."
  }

  assert {
    condition     = !strcontains(aws_iam_policy.forensic_evidence_shipper.policy, "kms:Decrypt")
    error_message = "Forensic shipper policy must stay encrypt-only (no kms:Decrypt)."
  }
}
