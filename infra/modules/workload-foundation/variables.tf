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

variable "enable_ssm_private_admin" {
  type        = bool
  default     = true
  description = "Whether to provision PrivateLink SSM Session Manager interface endpoints, scoped HTTPS egress, and a least-privilege EC2 instance profile."
}

variable "ssm_endpoint_services" {
  type        = set(string)
  default     = ["ssm", "ssmmessages", "ec2messages"]
  description = "Interface VPC Endpoint service short names supporting private Systems Manager Session Manager channels."

  validation {
    condition = (
      length(var.ssm_endpoint_services) == 3 &&
      alltrue([
        for svc in var.ssm_endpoint_services :
        contains(["ssm", "ssmmessages", "ec2messages"], svc)
      ])
    )
    error_message = "ssm_endpoint_services must specify the exact three Session Manager PrivateLink services: ssm, ssmmessages, and ec2messages."
  }
}

variable "ssm_endpoints_private_dns_enabled" {
  type        = bool
  default     = true
  description = "Whether to enable private DNS on the SSM Interface VPC Endpoints so regional service hostnames resolve inside the VPC."
}

variable "attach_vpc_endpoint_policy" {
  type        = bool
  default     = true
  description = "Whether to attach the account-scoped IAM policy document to the SSM Interface VPC Endpoints. Defaults to true for AWS; may be disabled only in emulators that drop the policy Version field on readback."
}

variable "allowed_https_egress_cidrs" {
  type        = list(string)
  default     = null
  description = "Explicit destination IPv4 CIDRs allowed for TCP 443 egress from the workload security group when enable_ssm_private_admin is true. Defaults to private_subnet_cidr_block."

  validation {
    condition = var.allowed_https_egress_cidrs == null ? true : (
      length(var.allowed_https_egress_cidrs) > 0 &&
      alltrue([
        for cidr in var.allowed_https_egress_cidrs :
        can(cidrnetmask(cidr)) ? (
          cidr != "0.0.0.0/0" && tonumber(split("/", cidr)[1]) >= 16
        ) : false
      ])
    )
    error_message = "allowed_https_egress_cidrs must contain valid IPv4 CIDRs (/16 or narrower) and must never include 0.0.0.0/0."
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
  description = "Additional tags applied to all resources."
}
