# Declarative zero-destroy import blocks for splitting the initial monolith
# workload-platform state into workload-network + workload-platform (ADR-0004).
# When var.migration_import_ids is null (fresh greenfield runs and post-migration
# steady state), every for_each collection is empty and no imports execute.

import {
  for_each = var.migration_import_ids != null ? { workload = var.migration_import_ids.vpc_id } : {}
  to       = module.workload_network.aws_vpc.workload
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { private = var.migration_import_ids.private_subnet_id } : {}
  to       = module.workload_network.aws_subnet.private
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { private = var.migration_import_ids.private_route_table_id } : {}
  to       = module.workload_network.aws_route_table.private
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { private = var.migration_import_ids.private_route_table_association_id } : {}
  to       = module.workload_network.aws_route_table_association.private
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { workload = var.migration_import_ids.workload_security_group_id } : {}
  to       = module.workload_network.aws_security_group.workload
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { workload = var.migration_import_ids.default_security_group_id } : {}
  to       = module.workload_network.aws_default_security_group.workload
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? { "0" = var.migration_import_ids.ssm_endpoint_security_group_id } : {}
  to       = module.workload_network.aws_security_group.ssm_endpoints[tonumber(each.key)]
  id       = each.value
}

import {
  for_each = var.migration_import_ids != null ? var.migration_import_ids.ssm_vpc_endpoint_ids : {}
  to       = module.workload_network.aws_vpc_endpoint.ssm[each.key]
  id       = each.value
}
