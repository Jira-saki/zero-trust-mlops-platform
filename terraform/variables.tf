variable "aws_region" {
  description = "AWS region to deploy all resources."
  type        = string
  default     = "ap-northeast-1"
}

variable "project_name" {
  description = "Short project identifier used for resource naming and tagging."
  type        = string
  default     = "zt-mlops"
}

variable "environment" {
  description = "Deployment environment label (e.g. lab, staging, prod)."
  type        = string
  default     = "lab"
}

variable "cluster_name" {
  description = "Name of the EKS cluster. Also drives VPC and subnet EKS discovery tags."
  type        = string
  default     = "zt-mlops-eks"
}

# ── Networking ──────────────────────────────────────────────────────────────

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "availability_zones" {
  description = "List of exactly two AZs to spread subnets across."
  type        = list(string)
  default     = ["ap-northeast-1a", "ap-northeast-1c"]

  validation {
    condition     = length(var.availability_zones) == 2
    error_message = "Exactly two availability zones must be provided to satisfy the dual-AZ requirement."
  }
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets (one per AZ)."
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24"]

  validation {
    condition     = length(var.public_subnet_cidrs) == 2
    error_message = "Exactly two public subnet CIDRs must be provided."
  }
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private subnets (one per AZ, used by EKS nodes)."
  type        = list(string)
  default     = ["10.0.11.0/24", "10.0.12.0/24"]

  validation {
    condition     = length(var.private_subnet_cidrs) == 2
    error_message = "Exactly two private subnet CIDRs must be provided."
  }
}

# ── EKS Compute ─────────────────────────────────────────────────────────────

variable "eks_cluster_version" {
  description = "Kubernetes version for the EKS control plane and managed node group."
  type        = string
  default     = "1.30"

  validation {
    condition     = can(regex("^1\\.(2[6-9]|[3-9][0-9])$", var.eks_cluster_version))
    error_message = "EKS cluster version must be 1.26 or later (e.g. \"1.30\")."
  }
}

variable "node_instance_type" {
  description = "EC2 instance type for Bottlerocket EKS nodes. FinOps guardrail: t3.medium or t3.large."
  type        = string
  default     = "t3.medium"

  validation {
    condition     = contains(["t3.medium", "t3.large"], var.node_instance_type)
    error_message = "FinOps guardrail: only t3.medium or t3.large are permitted."
  }
}

variable "node_ami_type" {
  description = "AMI type for the EKS managed node group. Must match the instance architecture."
  type        = string
  default     = "BOTTLEROCKET_x86_64"

  validation {
    condition     = contains(["BOTTLEROCKET_x86_64", "BOTTLEROCKET_ARM_64"], var.node_ami_type)
    error_message = "node_ami_type must be BOTTLEROCKET_x86_64 or BOTTLEROCKET_ARM_64."
  }
}

variable "node_desired_size" {
  description = "Desired number of EKS worker nodes."
  type        = number
  default     = 2
}

variable "node_min_size" {
  description = "Minimum number of EKS worker nodes (must be >= 2 for HA)."
  type        = number
  default     = 2

  validation {
    condition     = var.node_min_size >= 2
    error_message = "Minimum node count must be at least 2 to ensure workload availability."
  }
}

variable "node_max_size" {
  description = "Maximum number of EKS worker nodes (FinOps cap: 3 for the lab)."
  type        = number
  default     = 3

  validation {
    condition     = var.node_max_size <= 3
    error_message = "FinOps guardrail: maximum node count must not exceed 3 for lab deployments."
  }
}

variable "eks_public_access_cidrs" {
  description = <<-EOT
    CIDR blocks permitted to reach the EKS public API endpoint.
    Default is wide-open (0.0.0.0/0) for lab convenience – narrow this to your
    outbound IP (e.g. ["203.0.113.5/32"]) before any production use.
    Set endpoint_public_access = false in eks.tf to disable the public endpoint entirely.
  EOT
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "node_disk_size_gb" {
  description = "Size in GiB of the data EBS volume attached to each Bottlerocket node (container image storage)."
  type        = number
  default     = 20
}

# ── Flow Logs ────────────────────────────────────────────────────────────────

variable "flow_log_retention_days" {
  description = "Number of days to retain VPC Flow Log data in CloudWatch Logs."
  type        = number
  default     = 7

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653], var.flow_log_retention_days)
    error_message = "Retention must be a valid CloudWatch Logs retention period in days."
  }
}
