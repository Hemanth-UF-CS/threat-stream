# AWS reference deployment: VPC, EKS for the services, MSK for Kafka and
# ElastiCache for Redis. ClickHouse is expected as ClickHouse Cloud or a
# self-managed cluster (var.clickhouse_addr).
#
# This configuration is validated in CI (terraform validate) but has not
# been applied: everything in this repository runs locally without paid
# cloud resources. Applying it creates billable infrastructure.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.60" }
  }
}

provider "aws" {
  region = var.region
}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  azs  = slice(data.aws_availability_zones.available.names, 0, 3)
  tags = { project = "threatstream", managed_by = "terraform" }
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.13"

  name               = "${var.name}-vpc"
  cidr               = "10.40.0.0/16"
  azs                = local.azs
  private_subnets    = ["10.40.0.0/20", "10.40.16.0/20", "10.40.32.0/20"]
  public_subnets     = ["10.40.128.0/24", "10.40.129.0/24", "10.40.130.0/24"]
  enable_nat_gateway = true
  single_nat_gateway = true
  tags               = local.tags
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.24"

  cluster_name                   = var.name
  cluster_version                = "1.30"
  vpc_id                         = module.vpc.vpc_id
  subnet_ids                     = module.vpc.private_subnets
  cluster_endpoint_public_access = true

  eks_managed_node_groups = {
    workers = {
      instance_types = [var.node_instance_type]
      min_size       = 2
      max_size       = 8
      desired_size   = 3
    }
  }
  tags = local.tags
}

resource "aws_security_group" "data" {
  name        = "${var.name}-data"
  description = "Kafka and Redis reachable only from the EKS nodes"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description     = "Kafka TLS"
    from_port       = 9094
    to_port         = 9094
    protocol        = "tcp"
    security_groups = [module.eks.node_security_group_id]
  }
  ingress {
    description     = "Redis"
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [module.eks.node_security_group_id]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = local.tags
}

resource "aws_msk_cluster" "events" {
  cluster_name           = "${var.name}-events"
  kafka_version          = "3.6.0"
  number_of_broker_nodes = 3

  broker_node_group_info {
    instance_type   = var.msk_instance_type
    client_subnets  = module.vpc.private_subnets
    security_groups = [aws_security_group.data.id]
    storage_info {
      ebs_storage_info { volume_size = 200 }
    }
  }
  encryption_info {
    encryption_in_transit {
      client_broker = "TLS"
      in_cluster    = true
    }
  }
  configuration_info {
    arn      = aws_msk_configuration.events.arn
    revision = aws_msk_configuration.events.latest_revision
  }
  tags = local.tags
}

resource "aws_msk_configuration" "events" {
  name           = "${var.name}-config"
  kafka_versions = ["3.6.0"]
  # replication 3 with min.insync 2: an acked event survives one broker loss
  server_properties = <<-PROPS
    auto.create.topics.enable=false
    default.replication.factor=3
    min.insync.replicas=2
    num.partitions=12
  PROPS
}

resource "aws_elasticache_subnet_group" "redis" {
  name       = "${var.name}-redis"
  subnet_ids = module.vpc.private_subnets
}

resource "aws_elasticache_replication_group" "state" {
  replication_group_id       = "${var.name}-state"
  description                = "Correlation windows and anomaly baselines"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = var.redis_node_type
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  transit_encryption_enabled = true
  at_rest_encryption_enabled = true
  subnet_group_name          = aws_elasticache_subnet_group.redis.name
  security_group_ids         = [aws_security_group.data.id]
  tags                       = local.tags
}
