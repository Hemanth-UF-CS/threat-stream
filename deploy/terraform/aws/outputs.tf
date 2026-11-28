output "cluster_name" { value = module.eks.cluster_name }
output "kafka_bootstrap_brokers_tls" { value = aws_msk_cluster.events.bootstrap_brokers_tls }
output "redis_endpoint" { value = aws_elasticache_replication_group.state.primary_endpoint_address }
