# ── Networking outputs ───────────────────────────────────────────────────────

output "vpc_id" {
  description = "ID of the project VPC."
  value       = aws_vpc.main.id
}

output "vpc_cidr_block" {
  description = "CIDR block of the project VPC."
  value       = aws_vpc.main.cidr_block
}

output "public_subnet_ids" {
  description = "IDs of the public subnets (used by ALB / NLB)."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets (used by EKS nodes)."
  value       = aws_subnet.private[*].id
}

output "nat_gateway_id" {
  description = "ID of the single NAT Gateway (FinOps guardrail: one per VPC)."
  value       = aws_nat_gateway.main.id
}

output "nat_gateway_public_ip" {
  description = "Public EIP attached to the NAT Gateway."
  value       = aws_eip.nat.public_ip
}

output "s3_gateway_endpoint_id" {
  description = "ID of the S3 Gateway VPC Endpoint attached to private route tables."
  value       = aws_vpc_endpoint.s3.id
}

output "vpc_flow_log_group_name" {
  description = "CloudWatch Log Group name that receives VPC Flow Log records."
  value       = aws_cloudwatch_log_group.vpc_flow_logs.name
}

output "vpc_flow_log_id" {
  description = "ID of the VPC Flow Log resource."
  value       = aws_flow_log.main.id
}

# ── S3 / Storage outputs ─────────────────────────────────────────────────────

output "model_bucket_id" {
  description = "Name (ID) of the S3 bucket that stores ML model artifacts."
  value       = aws_s3_bucket.model_artifacts.id
}

output "model_bucket_arn" {
  description = "ARN of the ML model artifact S3 bucket (used in IRSA policy in Step 4)."
  value       = aws_s3_bucket.model_artifacts.arn
}

output "model_bucket_regional_domain" {
  description = "Regional domain name of the model artifact bucket (useful for KServe storage initializer config)."
  value       = aws_s3_bucket.model_artifacts.bucket_regional_domain_name
}

output "aws_account_id" {
  description = "AWS Account ID of the Terraform deployer (used to verify data perimeter exemption)."
  value       = data.aws_caller_identity.current.account_id
  sensitive   = false
}

output "terraform_caller_arn" {
  description = "IAM ARN of the entity running terraform apply/destroy – exempted from the S3 data perimeter deny."
  value       = data.aws_caller_identity.current.arn
  sensitive   = true
}

# ── EKS / Compute outputs ────────────────────────────────────────────────────

output "eks_cluster_name" {
  description = "Name of the EKS cluster."
  value       = aws_eks_cluster.main.name
}

output "eks_cluster_endpoint" {
  description = "HTTPS endpoint of the EKS Kubernetes API server."
  value       = aws_eks_cluster.main.endpoint
  sensitive   = true
}

output "eks_cluster_version" {
  description = "Kubernetes version running on the EKS control plane."
  value       = aws_eks_cluster.main.version
}

output "eks_cluster_arn" {
  description = "ARN of the EKS cluster (used by IRSA OIDC provider in Step 4)."
  value       = aws_eks_cluster.main.arn
}

output "eks_cluster_certificate_authority" {
  description = "Base64-encoded cluster CA certificate (used by kubeconfig and IRSA)."
  value       = aws_eks_cluster.main.certificate_authority[0].data
  sensitive   = true
}

output "eks_oidc_issuer_url" {
  description = "OIDC issuer URL for the EKS cluster – consumed by the IRSA module in Step 4."
  value       = aws_eks_cluster.main.identity[0].oidc[0].issuer
}

output "eks_node_role_arn" {
  description = "ARN of the IAM role attached to EKS worker nodes."
  value       = aws_iam_role.eks_nodes.arn
}

output "eks_node_group_status" {
  description = "Current status of the Bottlerocket managed node group."
  value       = aws_eks_node_group.bottlerocket.status
}

output "eks_launch_template_id" {
  description = "ID of the Launch Template enforcing IMDSv2 on EKS nodes."
  value       = aws_launch_template.eks_nodes.id
}

output "eks_control_plane_log_group" {
  description = "CloudWatch Log Group receiving EKS control plane audit logs."
  value       = aws_cloudwatch_log_group.eks_control_plane.name
}
