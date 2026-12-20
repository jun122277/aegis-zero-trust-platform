# Declarative zero-destroy state split (ADR-0004):
# 1. `removed` blocks with `destroy = false` release ownership of the 10 network and
#    PrivateLink resources after they are imported into `infra/envs/workload-network`.
# 2. `moved` blocks refactor the remaining 6 compute and node-IAM resources in-place
#    from `module.workload_foundation` to `module.workload_compute` with 0 destroy.

removed {
  from = module.workload_foundation.aws_vpc.workload

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_subnet.private

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_route_table.private

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_route_table_association.private

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_security_group.workload

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_default_security_group.workload

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_security_group.ssm_endpoints

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.workload_foundation.aws_vpc_endpoint.ssm

  lifecycle {
    destroy = false
  }
}

moved {
  from = module.workload_foundation.aws_iam_role.workload_node
  to   = module.workload_compute.aws_iam_role.workload_node
}

moved {
  from = module.workload_foundation.aws_iam_policy.workload_ssm_session
  to   = module.workload_compute.aws_iam_policy.workload_ssm_session
}

moved {
  from = module.workload_foundation.aws_iam_role_policy_attachment.workload_ssm_session
  to   = module.workload_compute.aws_iam_role_policy_attachment.workload_ssm_session
}

moved {
  from = module.workload_foundation.aws_iam_instance_profile.workload_node
  to   = module.workload_compute.aws_iam_instance_profile.workload_node
}

moved {
  from = module.workload_foundation.aws_network_interface.workload
  to   = module.workload_compute.aws_network_interface.workload
}

moved {
  from = module.workload_foundation.aws_instance.workload
  to   = module.workload_compute.aws_instance.workload
}
