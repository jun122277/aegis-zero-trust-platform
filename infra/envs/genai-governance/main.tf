provider "aws" {
  region  = var.aws_region
  profile = var.workload_aws_profile
}

# ---------------------------------------------------------------------------
# Plug into Workload VPC via ADR-0004 SSM Parameter Store Contract
# (Zero state-file coupling or export locks against workload-network)
# ---------------------------------------------------------------------------
data "aws_ssm_parameter" "vpc_id" {
  name            = "${var.network_ssm_contract_prefix}/vpc_id"
  with_decryption = false
}

data "aws_ssm_parameter" "private_subnet_id" {
  name            = "${var.network_ssm_contract_prefix}/private_subnet_id"
  with_decryption = false
}

data "aws_ssm_parameter" "workload_security_group_id" {
  name            = "${var.network_ssm_contract_prefix}/workload_security_group_id"
  with_decryption = false
}

locals {
  resolved_vpc_id                     = nonsensitive(data.aws_ssm_parameter.vpc_id.value)
  resolved_private_subnet_id          = nonsensitive(data.aws_ssm_parameter.private_subnet_id.value)
  resolved_workload_security_group_id = nonsensitive(data.aws_ssm_parameter.workload_security_group_id.value)
}

module "genai_bedrock_governance" {
  source = "../../modules/genai-bedrock-governance"

  name_prefix                       = "aegis-genai"
  vpc_id                            = local.resolved_vpc_id
  private_subnet_id                 = local.resolved_private_subnet_id
  workload_security_group_id        = local.resolved_workload_security_group_id
  enable_bedrock_privatelink        = var.enable_bedrock_privatelink
  attach_vpc_endpoint_policy        = var.attach_vpc_endpoint_policy
  application_inference_profile_arn = var.application_inference_profile_arn
  guardrail_arn                     = var.guardrail_arn
  guardrail_version                 = var.guardrail_version
  knowledge_base_arn                = var.knowledge_base_arn
  invocation_log_worm_bucket_arn    = var.invocation_log_worm_bucket_arn
  invocation_log_kms_key_arn        = var.invocation_log_kms_key_arn
  ssm_governance_prefix             = var.ssm_governance_prefix

  tags = merge(var.tags, {
    Environment = "workload-genai-governance"
    ADR         = "ADR-0007"
  })
}

check "genai_bedrock_governance_invariants" {
  assert {
    condition     = startswith(local.resolved_vpc_id, "vpc-") && startswith(local.resolved_private_subnet_id, "subnet-")
    error_message = "Continuous check failed: workload-network SSM contract did not return valid VPC and subnet IDs."
  }

  assert {
    condition     = !endswith(module.genai_bedrock_governance.pinned_guardrail_identifier, ":DRAFT")
    error_message = "Continuous check failed: runtime Guardrail identifier must never reference mutable DRAFT."
  }

  assert {
    condition     = strcontains(module.genai_bedrock_governance.triage_runtime_policy_json, "bedrock:GuardrailIdentifier")
    error_message = "Continuous check failed: triage runtime IAM policy must enforce bedrock:GuardrailIdentifier."
  }
}
