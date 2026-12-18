variable "name_prefix" {
  type        = string
  description = "Prefix applied to Workload VPC and compute resources."

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-30 lowercase alphanumeric characters or hyphens."
  }
}

variable "vpc_cidr_block" {
  type        = string
  default     = "10.40.0.0/16"
  description = "IPv4 CIDR for the isolated Workload VPC."

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr_block))
    error_message = "vpc_cidr_block must be a valid IPv4 CIDR."
  }
}

variable "private_subnet_cidr_block" {
  type        = string
  default     = "10.40.10.0/24"
  description = "IPv4 CIDR for the private workload subnet."

  validation {
    condition     = can(cidrnetmask(var.private_subnet_cidr_block))
    error_message = "private_subnet_cidr_block must be a valid IPv4 CIDR."
  }
}

variable "availability_zone" {
  type        = string
  default     = "us-east-1a"
  description = "Availability Zone hosting the initial single-subnet workload foundation."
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

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional tags applied to all resources."
}
