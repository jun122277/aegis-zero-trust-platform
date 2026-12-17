provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

run "reject_wildcard_oidc_subject" {
  command = plan

  variables {
    github_repository        = "jun122277/aegis-zero-trust-platform"
    allowed_oidc_subjects    = ["repo:jun122277/aegis-zero-trust-platform:*"]
    forensic_worm_bucket_arn = "arn:aws:s3:::aegis-forensic-worm-222222222222"
    forensic_kms_key_arn     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  }

  expect_failures = [
    var.allowed_oidc_subjects,
  ]
}

run "reject_foreign_repository_oidc_subject" {
  command = plan

  variables {
    github_repository        = "jun122277/aegis-zero-trust-platform"
    allowed_oidc_subjects    = ["repo:untrusted-fork/aegis-zero-trust-platform:ref:refs/heads/main"]
    forensic_worm_bucket_arn = "arn:aws:s3:::aegis-forensic-worm-222222222222"
    forensic_kms_key_arn     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  }

  expect_failures = [
    var.allowed_oidc_subjects,
  ]
}

run "reject_wildcard_allowed_region" {
  command = plan

  variables {
    github_repository        = "jun122277/aegis-zero-trust-platform"
    allowed_oidc_subjects    = ["repo:jun122277/aegis-zero-trust-platform:ref:refs/heads/main"]
    allowed_regions          = ["us-*"]
    forensic_worm_bucket_arn = "arn:aws:s3:::aegis-forensic-worm-222222222222"
    forensic_kms_key_arn     = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  }

  expect_failures = [
    var.allowed_regions,
  ]
}

run "provision_scp_oidc_and_permissions_boundary" {
  command = apply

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
    bootstrap_organization   = true
  }

  assert {
    condition     = output.scp_byte_length > 0 && output.scp_byte_length <= 5120
    error_message = "SCP policy size must remain within AWS 5,120-byte hard quota."
  }

  assert {
    condition     = output.scp_policy_id != null
    error_message = "Guardrail SCP must be created and attached in AWS Organizations."
  }

  assert {
    condition     = aws_iam_role.github_oidc_deployer.permissions_boundary == aws_iam_policy.workload_boundary.arn
    error_message = "GitHub OIDC deployer role must carry the anti-escalation permissions boundary."
  }

  assert {
    condition     = strcontains(output.scp_policy_json, "DenyDisablingSecurityAndAuditControls")
    error_message = "SCP must deny disabling CloudTrail, GuardDuty, Config, and S3 Public Access Block."
  }

  assert {
    condition     = strcontains(aws_iam_policy.workload_boundary.policy, "DenyCreatingUnboundedIamRoles")
    error_message = "Permissions boundary must block creating roles without the boundary attached."
  }
}
