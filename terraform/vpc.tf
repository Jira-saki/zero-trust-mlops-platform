################################################################################
# vpc.tf – VPC, Subnets, Single NAT GW, S3 Gateway Endpoint, VPC Flow Logs
#
# FinOps guardrail: exactly ONE NAT Gateway (single_nat_gateway pattern).
# EKS discovery tags applied to both public and private subnets.
# S3 Gateway Endpoint associated ONLY with private route tables so pod-to-S3
# traffic never leaves the AWS backbone.
# VPC Flow Logs shipped to CloudWatch with a 7-day retention window.
################################################################################

locals {
  # Convenience aliases used throughout this file.
  az_count = length(var.availability_zones)
}

# ── VPC ─────────────────────────────────────────────────────────────────────

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true # Required for EKS + private endpoint resolution.

  tags = {
    Name                                        = "${var.project_name}-vpc"
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
  }
}

# ── Internet Gateway ─────────────────────────────────────────────────────────

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-igw"
  }
}

# ── Public Subnets ───────────────────────────────────────────────────────────
# EKS tag: kubernetes.io/role/elb=1 tells the AWS Load Balancer Controller
# that internet-facing load balancers may be placed here.

resource "aws_subnet" "public" {
  count = local.az_count

  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = true # trivy:ignore:AVD-AWS-0164 -- public subnets intentionally auto-assign IPs; EKS ALB controller and NAT GW EIP require public accessibility.

  tags = {
    Name                                        = "${var.project_name}-public-${var.availability_zones[count.index]}"
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
    "kubernetes.io/role/elb"                    = "1"
  }
}

# ── Private Subnets ──────────────────────────────────────────────────────────
# EKS tag: kubernetes.io/role/internal-elb=1 tells the AWS Load Balancer
# Controller that internal load balancers may be placed here.
# EKS nodes run exclusively in these subnets.

resource "aws_subnet" "private" {
  count = local.az_count

  vpc_id            = aws_vpc.main.id
  cidr_block        = var.private_subnet_cidrs[count.index]
  availability_zone = var.availability_zones[count.index]

  tags = {
    Name                                        = "${var.project_name}-private-${var.availability_zones[count.index]}"
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
    "kubernetes.io/role/internal-elb"           = "1"
  }
}

# ── Elastic IP for NAT Gateway ───────────────────────────────────────────────

resource "aws_eip" "nat" {
  domain = "vpc"

  tags = {
    Name = "${var.project_name}-nat-eip"
  }

  # Ensure the IGW exists before we request the EIP.
  depends_on = [aws_internet_gateway.main]
}

# ── NAT Gateway (single – FinOps guardrail) ──────────────────────────────────
# Placed in public-subnet-0 (first AZ). Private subnets in both AZs route
# through this single NAT GW.  For a lab environment the cross-AZ data-transfer
# cost is acceptable and the saving on the second NAT GW dominates.

resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id

  tags = {
    Name = "${var.project_name}-nat-gw"
  }

  depends_on = [aws_internet_gateway.main]
}

# ── Route Tables ─────────────────────────────────────────────────────────────

# Public route table: default route via IGW.
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = {
    Name = "${var.project_name}-rt-public"
  }
}

resource "aws_route_table_association" "public" {
  count = local.az_count

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# Private route table: default route via the single NAT Gateway.
# A single route table covers both private subnets; EKS only requires
# the nodes to reach the internet – not AZ-local NAT GWs.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.main.id
  }

  tags = {
    Name = "${var.project_name}-rt-private"
  }
}

resource "aws_route_table_association" "private" {
  count = local.az_count

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# ── S3 Gateway VPC Endpoint ───────────────────────────────────────────────────
# Gateway endpoints are free and keep all S3 traffic (model artifacts, ECR
# layer pulls via S3) entirely on the AWS backbone – no NAT GW data charges.
# Associated ONLY with the private route table so nodes/pods use it; public
# subnets still reach S3 via the IGW / internet path (not needed for workloads).

data "aws_region" "current" {}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"

  route_table_ids = [aws_route_table.private.id]

  tags = {
    Name = "${var.project_name}-vpce-s3"
  }
}

# ── VPC Flow Logs ─────────────────────────────────────────────────────────────

#trivy:ignore:AVD-AWS-0017
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/flow-logs/${var.project_name}"
  retention_in_days = var.flow_log_retention_days

  tags = {
    Name = "${var.project_name}-vpc-flow-logs"
  }
}

# IAM role that allows the VPC Flow Logs service to publish to CloudWatch Logs.
resource "aws_iam_role" "vpc_flow_logs" {
  name = "${var.project_name}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "VpcFlowLogsAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "vpc-flow-logs.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = {
    Name = "${var.project_name}-vpc-flow-logs-role"
  }
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "${var.project_name}-vpc-flow-logs-policy"
  role = aws_iam_role.vpc_flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowCloudWatchLogsWrite"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams"
        ]
        Resource = "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"
      }
    ]
  })
}

resource "aws_flow_log" "main" {
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.vpc_flow_logs.arn
  log_destination = aws_cloudwatch_log_group.vpc_flow_logs.arn

  tags = {
    Name = "${var.project_name}-vpc-flow-log"
  }

  depends_on = [aws_iam_role_policy.vpc_flow_logs]
}
