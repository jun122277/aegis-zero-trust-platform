variable "name_prefix" {
  type        = string
  description = "Prefix applied to Workload node IAM, ENI, and EC2 compute resources."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-30 lowercase alphanumeric characters or hyphens."
  }
}

variable "private_subnet_id" {
  type        = string
  description = "ID of the isolated private subnet resolved from the workload-network SSM Parameter Store contract."

  validation {
    condition     = can(regex("^subnet-[a-f0-9]+$", var.private_subnet_id))
    error_message = "private_subnet_id must be a valid AWS subnet ID (subnet-...)."
  }
}

variable "workload_security_group_id" {
  type        = string
  description = "ID of the workload security group resolved from the workload-network SSM Parameter Store contract."

  validation {
    condition     = can(regex("^sg-[a-f0-9]+$", var.workload_security_group_id))
    error_message = "workload_security_group_id must be a valid AWS security group ID (sg-...)."
  }
}

variable "default_security_group_id" {
  type        = string
  description = "ID of the closed VPC default security group resolved from the workload-network SSM Parameter Store contract."

  validation {
    condition     = can(regex("^sg-[a-f0-9]+$", var.default_security_group_id))
    error_message = "default_security_group_id must be a valid AWS security group ID (sg-...)."
  }
}

variable "enable_ssm_private_admin" {
  type        = bool
  default     = true
  description = "Whether to attach the least-privilege PrivateLink SSM Session Manager IAM role and instance profile."
}

variable "ssm_vpc_endpoint_ids" {
  type        = map(string)
  default     = {}
  description = "Map of PrivateLink SSM endpoint IDs (ssm, ssmmessages, ec2messages) resolved from SSM Parameter Store to enforce aws:SourceVpce."
}

variable "instance_ami_id" {
  type        = string
  default     = "ami-024f768332f0"
  description = "Approved AMI ID. The default is the LocalStack Amazon Linux 2023 fixture; supply a region-approved AMI for AWS."

  validation {
    condition     = can(regex("^ami-[a-f0-9]+$", var.instance_ami_id))
    error_message = "instance_ami_id must be an AMI ID such as ami-0123456789abcdef0."
  }
}

variable "instance_type" {
  type        = string
  default     = "t3.micro"
  description = "Instance type for the isolated workload node."
}

variable "metadata_http_tokens" {
  type        = string
  default     = "required"
  description = "Instance Metadata Service token mode. IMDSv1 is prohibited."

  validation {
    condition     = var.metadata_http_tokens == "required"
    error_message = "IMDSv2 is mandatory: metadata_http_tokens must be exactly 'required'."
  }
}

variable "root_volume_size_gib" {
  type        = number
  default     = 20
  description = "Encrypted root EBS volume size in GiB."

  validation {
    condition     = var.root_volume_size_gib >= 8 && var.root_volume_size_gib <= 100
    error_message = "root_volume_size_gib must be between 8 and 100 GiB."
  }
}

variable "instance_role_permissions_boundary_arn" {
  type        = string
  default     = null
  description = "Optional customer-managed IAM permissions boundary ARN attached to the workload EC2 role."

  validation {
    condition     = var.instance_role_permissions_boundary_arn == null ? true : can(regex("^arn:aws:iam::[0-9]{12}:policy/.+$", var.instance_role_permissions_boundary_arn))
    error_message = "instance_role_permissions_boundary_arn must be null or a valid customer-managed IAM policy ARN."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to all compute and node IAM resources."
}
