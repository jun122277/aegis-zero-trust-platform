provider "aws" {
  profile = "default"
  region  = "us-east-1"
}

variables {
  name_prefix                       = "aegis-genai"
  vpc_id                            = "vpc-0123456789abcdef0"
  private_subnet_id                 = "subnet-0123456789abcdef1"
  workload_security_group_id        = "sg-0123456789abcdef2"
  application_inference_profile_arn = "arn:aws:bedrock:us-east-1:111111111111:application-inference-profile/aegis-sre-triage-prod"
  guardrail_arn                     = "arn:aws:bedrock:us-east-1:111111111111:guardrail/aegisgr01prod"
  guardrail_version                 = "3"
  knowledge_base_arn                = "arn:aws:bedrock:us-east-1:111111111111:knowledge-base/aegiskb01prod"
  invocation_log_worm_bucket_arn    = "arn:aws:s3:::aegis-audit-worm-222222222222"
  invocation_log_kms_key_arn        = "arn:aws:kms:us-east-1:222222222222:key/00000000-1111-2222-3333-444444444444"
  ssm_governance_prefix             = "/aegis/genai/governance"
}

# ---------------------------------------------------------------------------
# Negative guardrails: AIP-C01 architectural & security traps rejected at plan
# ---------------------------------------------------------------------------
run "reject_control_plane_bedrock_endpoint_on_runtime_tier" {
  command = plan

  variables {
    bedrock_runtime_endpoint_services = ["bedrock-runtime", "bedrock-agent"]
  }

  expect_failures = [
    var.bedrock_runtime_endpoint_services,
  ]
}

run "reject_raw_foundation_model_arn_bypassing_inference_profile" {
  command = plan

  variables {
    application_inference_profile_arn = "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-5-sonnet-20241022-v2:0"
  }

  expect_failures = [
    var.application_inference_profile_arn,
  ]
}

run "reject_mutable_draft_guardrail_version" {
  command = plan

  variables {
    guardrail_version = "DRAFT"
  }

  expect_failures = [
    var.guardrail_version,
  ]
}

run "reject_same_account_invocation_log_kms_key" {
  command = plan

  variables {
    invocation_log_kms_key_arn = "arn:aws:kms:us-east-1:111111111111:key/00000000-1111-2222-3333-444444444444"
  }

  expect_failures = [
    aws_iam_policy.triage_runtime,
  ]
}

run "reject_non_hierarchical_governance_ssm_prefix" {
  command = plan

  variables {
    ssm_governance_prefix = "genai/governance/"
  }

  expect_failures = [
    var.ssm_governance_prefix,
  ]
}

# ---------------------------------------------------------------------------
# Positive plan: 4-plane PrivateLink data-plane isolation + Guardrail IAM
# ---------------------------------------------------------------------------
run "plan_data_plane_privatelink_and_pinned_guardrail_iam" {
  command = plan

  assert {
    condition = (
      length(aws_vpc_endpoint.bedrock_data_plane) == 2 &&
      alltrue([
        for svc, ep in aws_vpc_endpoint.bedrock_data_plane :
        ep.vpc_endpoint_type == "Interface" &&
        ep.private_dns_enabled == true &&
        endswith(ep.service_name, ".${svc}")
      ])
    )
    error_message = "Exactly two Bedrock data-plane Interface VPC Endpoints (bedrock-runtime, bedrock-agent-runtime) must be planned."
  }

  assert {
    condition     = length(aws_security_group.bedrock_endpoints[0].egress) == 0 && length(local.bedrock_endpoint_ingress_rules[0].cidr_blocks) == 0
    error_message = "Bedrock endpoint security group must accept TCP 443 only from the workload security group and allow zero egress."
  }

  assert {
    condition     = strcontains(data.aws_iam_policy_document.bedrock_vpc_endpoint[0].json, "aws:PrincipalAccount") && !strcontains(data.aws_iam_policy_document.bedrock_vpc_endpoint[0].json, "DeleteGuardrail")
    error_message = "Bedrock VPC endpoint policy must restrict calls to same-account data-plane verbs."
  }

  assert {
    condition     = output.pinned_guardrail_identifier == "arn:aws:bedrock:us-east-1:111111111111:guardrail/aegisgr01prod:3"
    error_message = "Guardrail identifier must pin exact numeric release version :3."
  }

  assert {
    condition     = length(aws_ssm_parameter.genai_contract) == 8
    error_message = "GenAI governance module must plan all 8 SSM Parameter Store contract attributes when PrivateLink is enabled."
  }
}

# ---------------------------------------------------------------------------
# Live LocalStack apply: IAM roles, Confused Deputy trust & SSM contract
# ---------------------------------------------------------------------------
run "provision_genai_iam_and_ssm_contract_in_localstack" {
  command = apply

  variables {
    enable_bedrock_privatelink = false
  }

  assert {
    condition     = strcontains(aws_iam_policy.triage_runtime.policy, "bedrock:GuardrailIdentifier") && strcontains(aws_iam_policy.triage_runtime.policy, "aegisgr01prod:3")
    error_message = "Runtime IAM policy must enforce bedrock:GuardrailIdentifier with pinned version :3."
  }

  assert {
    condition     = strcontains(aws_iam_policy.triage_runtime.policy, "application-inference-profile/aegis-sre-triage-prod") && !strcontains(aws_iam_policy.triage_runtime.policy, "foundation-model/anthropic")
    error_message = "Runtime IAM policy must scope model invocation strictly to the Application Inference Profile ARN."
  }

  assert {
    condition     = strcontains(aws_iam_role.invocation_logging.assume_role_policy, "aws:SourceAccount") && !strcontains(aws_iam_policy.invocation_logging.policy, "kms:Decrypt")
    error_message = "Model Invocation Logging role must enforce Confused Deputy conditions and stay encrypt-only (no kms:Decrypt)."
  }

  assert {
    condition     = contains(output.ssm_governance_parameter_names, "/aegis/genai/governance/guardrail_identifier") && contains(output.ssm_governance_parameter_names, "/aegis/genai/governance/invocation_log_worm_uri")
    error_message = "GenAI governance contract parameters must be provisioned in SSM Parameter Store."
  }
}
