variable "region" {
  type    = string
  default = "us-east-1"
}
variable "name" {
  type    = string
  default = "threatstream"
}
variable "node_instance_type" {
  type    = string
  default = "m6i.large"
}
variable "msk_instance_type" {
  type    = string
  default = "kafka.m5.large"
}
variable "redis_node_type" {
  type    = string
  default = "cache.r6g.large"
}
variable "clickhouse_addr" {
  type        = string
  description = "ClickHouse native endpoint used by sink and api"
  default     = ""
}
