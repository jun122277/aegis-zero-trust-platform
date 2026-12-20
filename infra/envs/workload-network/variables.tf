variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region hosting the isolated Workload network perimeter."
}

variable "workload_aws_profile" {
  type        = string
  default     = "default"
  description = "AWS shared credentials/SSO profile targeting the workload account."
}

variable "ssm_contract_prefix" {
  type        = string
  default     = "/aegis/workload/network"
  description = "SSM Parameter Store prefix publishing the loose-coupled network contract for downstream workload states."
}

variable "attach_vpc_endpoint_policy" {
  type        = bool
  default     = true
  description = "Whether to attach the custom aws:PrincipalAccount policy to the SSM Interface VPC Endpoints. Keep true in AWS; LocalStack 2026.12.0 strips the JSON Version key on DescribeVpcEndpoints readback."
}

variable "migration_import_ids" {
  type = object({
    vpc_id                             = string
    private_subnet_id                  = string
    private_route_table_id             = string
    private_route_table_association_id = string
    workload_security_group_id         = string
    default_security_group_id          = string
    ssm_endpoint_security_group_id     = string
    ssm_vpc_endpoint_ids               = map(string)
  })
  default     = null
  description = "Optional existing resource IDs supplied once during the non-destructive monolith-to-split state migration (ADR-0004). Leave null for normal operations and fresh deployments."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to Workload network resources."
}
