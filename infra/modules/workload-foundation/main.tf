locals {
  common_tags = merge(
    {
      ManagedBy    = "terraform"
      Platform     = "aegis-zero-trust-platform"
      SecurityTier = "workload-foundation"
    },
    var.tags
  )

  workload_security_group_ids = [
    aws_security_group.workload.id,
    aws_default_security_group.workload.id,
  ]
}

resource "aws_vpc" "workload" {
  cidr_block           = var.vpc_cidr_block
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-vpc"
  })
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.workload.id
  cidr_block              = var.private_subnet_cidr_block
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private-a"
    Tier = "private"
  })
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.workload.id

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-private"
  })
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

resource "aws_security_group" "workload" {
  name                   = "${var.name_prefix}-workload"
  description            = "Deny all inbound and outbound traffic until explicit service paths are designed."
  vpc_id                 = aws_vpc.workload.id
  revoke_rules_on_delete = true

  ingress = []
  egress  = []

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-workload"
  })
}

resource "aws_default_security_group" "workload" {
  vpc_id = aws_vpc.workload.id

  ingress = []
  egress  = []
}

resource "aws_network_interface" "workload" {
  subnet_id       = aws_subnet.private.id
  security_groups = local.workload_security_group_ids
  description     = "Private primary interface for the isolated workload instance."

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-primary-eni"
  })
}

resource "aws_instance" "workload" {
  ami           = var.instance_ami_id
  instance_type = var.instance_type

  network_interface {
    network_interface_id  = aws_network_interface.workload.id
    device_index          = 0
    delete_on_termination = false
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = var.metadata_http_tokens
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gib
    encrypted             = true
    delete_on_termination = true
  }

  tags = merge(local.common_tags, {
    Name = "${var.name_prefix}-node-01"
  })
}
