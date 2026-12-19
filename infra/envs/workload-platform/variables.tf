variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region hosting the initial Workload foundation."
}

variable "workload_aws_profile" {
  type        = string
  default     = "default"
  description = "AWS shared credentials/SSO profile targeting the workload account."
}

variable "instance_ami_id" {
  type        = string
  default     = "ami-024f768332f0"
  description = "Approved AMI ID. The default LocalStack fixture must be replaced with the approved account/region AMI for AWS."
}

variable "attach_vpc_endpoint_policy" {
  type        = bool
  default     = true
  description = "Whether to attach the custom aws:PrincipalAccount policy to the SSM Interface VPC Endpoints. Keep true in AWS; LocalStack 2026.12.0 strips the JSON Version key on DescribeVpcEndpoints readback."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to the Workload foundation."
}
