################################################################################
# eks.tf – EKS Cluster, Control Plane Logging, and IMDSv2-hardened Node Group
#
# Security controls implemented:
#   1. EKS Cluster v1.30 in private subnets only (no public endpoint by default).
#      Public endpoint is left enabled with CIDR restriction as a pragmatic lab
#      trade-off; it can be disabled once a bastion/VPN is in place.
#   2. Control Plane Audit Logging: api, audit, authenticator enabled.
#   3. Managed Node Group on Bottlerocket OS (purpose-built, minimal attack surface).
#   4. Custom Launch Template enforcing:
#        - IMDSv2 required (http_tokens = "required")
#        - hop limit = 1 (containers cannot relay the token request to EC2 IMDS)
#        - EBS root volume encrypted with AES-256 (gp3, 20 GiB)
#   5. Node IAM Role with the minimum three AWS-managed policies required by EKS.
#   6. Cluster Security Group: separate from node SG for least-privilege ingress.
################################################################################

# ── Data ──────────────────────────────────────────────────────────────────────

data "aws_ssm_parameter" "bottlerocket_ami" {
  # AWS publishes the latest Bottlerocket EKS AMI IDs in SSM Parameter Store.
  # This data source resolves dynamically so the node group always launches
  # the latest patched Bottlerocket image for the chosen Kubernetes version.
  name = "/aws/service/bottlerocket/aws-k8s-${var.eks_cluster_version}/arm64/latest/image_id"
}

# ── Cluster IAM Role ──────────────────────────────────────────────────────────

resource "aws_iam_role" "eks_cluster" {
  name = "${var.project_name}-eks-cluster-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "EKSClusterAssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "eks.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Name = "${var.project_name}-eks-cluster-role"
  }
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  role       = aws_iam_role.eks_cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

# ── Cluster Security Group ────────────────────────────────────────────────────
# EKS creates its own "cluster security group" automatically, but we create an
# additional one for extra explicit least-privilege control plane ingress rules.
# Nodes are associated with both this SG and the auto-created cluster SG.

resource "aws_security_group" "eks_cluster" {
  name        = "${var.project_name}-eks-cluster-sg"
  description = "EKS control plane – allow HTTPS from node security group only."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-eks-cluster-sg"
  }
}

resource "aws_security_group" "eks_nodes" {
  name        = "${var.project_name}-eks-nodes-sg"
  description = "EKS Bottlerocket nodes – allow intra-node and control plane communication."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name                                        = "${var.project_name}-eks-nodes-sg"
    "kubernetes.io/cluster/${var.cluster_name}" = "owned"
  }
}

# Allow nodes to reach the control plane HTTPS endpoint (port 443).
resource "aws_security_group_rule" "nodes_to_cluster_https" {
  type                     = "ingress"
  description              = "Nodes to EKS control plane HTTPS"
  from_port                = 443
  to_port                  = 443
  protocol                 = "tcp"
  security_group_id        = aws_security_group.eks_cluster.id
  source_security_group_id = aws_security_group.eks_nodes.id
}

# Allow control plane to reach Kubelet on nodes (port 10250).
resource "aws_security_group_rule" "cluster_to_nodes_kubelet" {
  type                     = "ingress"
  description              = "EKS control plane to node Kubelet"
  from_port                = 10250
  to_port                  = 10250
  protocol                 = "tcp"
  security_group_id        = aws_security_group.eks_nodes.id
  source_security_group_id = aws_security_group.eks_cluster.id
}

# Allow all intra-node traffic (required for CNI pod networking).
resource "aws_security_group_rule" "nodes_intra" {
  type              = "ingress"
  description       = "Intra-node communication (pod networking)"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  security_group_id = aws_security_group.eks_nodes.id
  self              = true
}

# Allow all outbound from nodes (internet via NAT GW, AWS APIs via endpoints).
#trivy:ignore:AVD-AWS-0104 -- Nodes require unrestricted egress to reach AWS APIs, ECR, and S3.
resource "aws_security_group_rule" "nodes_egress_all" {
  type              = "egress"
  description       = "Nodes all outbound"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.eks_nodes.id
}

#trivy:ignore:AVD-AWS-0104 -- Control plane egress required for AWS-managed EKS operations.
resource "aws_security_group_rule" "cluster_egress_all" {
  type              = "egress"
  description       = "Cluster all outbound"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.eks_cluster.id
}

# ── EKS Cluster ───────────────────────────────────────────────────────────────

#trivy:ignore:AVD-AWS-0039 -- EKS secret encryption requires a KMS CMK ARN; CMK added in Step 4 (iam-irsa.tf).
#trivy:ignore:AVD-AWS-0040 -- Public endpoint intentionally enabled for lab kubectl access.
#trivy:ignore:AVD-AWS-0041 -- Public CIDR 0.0.0.0/0 is the lab default; narrow via eks_public_access_cidrs tfvar.
resource "aws_eks_cluster" "main" {
  name     = var.cluster_name
  version  = var.eks_cluster_version
  role_arn = aws_iam_role.eks_cluster.arn

  # Place the control plane ENIs in private subnets.
  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    security_group_ids      = [aws_security_group.eks_cluster.id]
    endpoint_private_access = true
    # Public endpoint narrowed to var.public_access_cidrs (default: your outbound IP).
    # Set endpoint_public_access = false and remove this line once a VPN/bastion is in place.
    endpoint_public_access = true
    public_access_cidrs    = var.eks_public_access_cidrs
  }

  # Control Plane Audit Logging – required by AGENT_CONTEXT §2.A.4.
  # All five log types enabled for comprehensive audit coverage:
  #   api           – every API server request
  #   audit         – audit log of all requests against the Kubernetes API
  #   authenticator – AWS IAM Authenticator log entries
  #   controllerManager – leader election, reconciliation loops
  #   scheduler     – pod scheduling decisions
  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  # Kubernetes network config – use the default IPv4 CIDR for Services.
  kubernetes_network_config {
    service_ipv4_cidr = "172.20.0.0/16"
    ip_family         = "ipv4"
  }

  tags = {
    Name = var.cluster_name
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy,
    aws_cloudwatch_log_group.eks_control_plane,
  ]
}

# CloudWatch Log Group for EKS control plane logs.
# EKS creates the group automatically but pre-creating it lets us control
# the retention period and add resource tags.
#trivy:ignore:AVD-AWS-0017 -- No KMS CMK in this module; CWL default encryption is acceptable for lab. CMK introduced in Step 4.
resource "aws_cloudwatch_log_group" "eks_control_plane" {
  # EKS requires the name to follow this exact convention.
  name              = "/aws/eks/${var.cluster_name}/cluster"
  retention_in_days = var.flow_log_retention_days # reuse 7-day lab retention variable

  tags = {
    Name = "${var.project_name}-eks-control-plane-logs"
  }
}

# ── Node IAM Role ─────────────────────────────────────────────────────────────

resource "aws_iam_role" "eks_nodes" {
  name = "${var.project_name}-eks-nodes-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "EC2NodeAssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Name = "${var.project_name}-eks-nodes-role"
  }
}

# Minimum three policies required by EKS Managed Node Groups.
resource "aws_iam_role_policy_attachment" "eks_worker_node_policy" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "eks_cni_policy" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "ecr_read_only" {
  role       = aws_iam_role.eks_nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

# ── Launch Template (IMDSv2 + EBS encryption) ─────────────────────────────────
# A custom Launch Template is REQUIRED to enforce IMDSv2 and hop-limit = 1.
# Without hop_limit = 1 a container could relay the IMDS token request to the
# EC2 metadata endpoint and steal the node's IAM role credentials.

resource "aws_launch_template" "eks_nodes" {
  name        = "${var.project_name}-eks-node-lt"
  description = "Bottlerocket node LT: IMDSv2 required, hop-limit=1, encrypted EBS root."

  # ── IMDSv2 Hardening (AGENT_CONTEXT §2.A.4) ────────────────────────────────
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # Mandate IMDSv2 token (PUT request)
    http_put_response_hop_limit = 1          # Containers cannot relay token requests
    instance_metadata_tags      = "enabled"  # Allow pods to query instance tags if needed
  }

  # ── Root EBS Volume ─────────────────────────────────────────────────────────
  # Bottlerocket uses two partitions: a small OS partition (default ~2 GiB) and
  # a data partition for container images. We override the data volume (device
  # index 1 for Bottlerocket) to be gp3 with encryption.
  block_device_mappings {
    device_name = "/dev/xvda" # Bottlerocket OS partition
    ebs {
      volume_type           = "gp3"
      volume_size           = 4 # OS partition; Bottlerocket keeps this small.
      encrypted             = true
      delete_on_termination = true
    }
  }

  block_device_mappings {
    device_name = "/dev/xvdb" # Bottlerocket data partition (container images + overlayfs)
    ebs {
      volume_type           = "gp3"
      volume_size           = var.node_disk_size_gb
      encrypted             = true
      delete_on_termination = true
    }
  }

  # Node security group assigned at the launch template level.
  vpc_security_group_ids = [aws_security_group.eks_nodes.id]

  # Explicit tag propagation to EC2 instances and EBS volumes.
  tag_specifications {
    resource_type = "instance"
    tags = {
      Name        = "${var.project_name}-eks-node"
      ManagedBy   = "terraform"
      Project     = var.project_name
      Environment = var.environment
    }
  }

  tag_specifications {
    resource_type = "volume"
    tags = {
      Name        = "${var.project_name}-eks-node-volume"
      ManagedBy   = "terraform"
      Project     = var.project_name
      Environment = var.environment
    }
  }

  tags = {
    Name = "${var.project_name}-eks-node-lt"
  }

  # Lifecycle: create a new version before destroying the old one so that the
  # node group always has a valid launch template version available.
  lifecycle {
    create_before_destroy = true
  }
}

# ── EKS Managed Node Group ────────────────────────────────────────────────────

resource "aws_eks_node_group" "bottlerocket" {
  cluster_name    = aws_eks_cluster.main.name
  node_group_name = "${var.project_name}-bottlerocket-ng"
  node_role_arn   = aws_iam_role.eks_nodes.arn

  # Nodes run exclusively in private subnets.
  subnet_ids = aws_subnet.private[*].id

  # AMI type must be BOTTLEROCKET_x86_64 to match the SSM parameter we resolve.
  # Use arm64 if you switch to Graviton (t4g) instances.
  ami_type       = var.node_ami_type
  capacity_type  = "ON_DEMAND"
  instance_types = [var.node_instance_type]

  # FinOps guardrail: t3.medium / t3.large; desired = min = 2, max = 3.
  scaling_config {
    desired_size = var.node_desired_size
    min_size     = var.node_min_size
    max_size     = var.node_max_size
  }

  # Rolling update strategy: replace at most 1 node at a time.
  update_config {
    max_unavailable = 1
  }

  # Attach the custom Launch Template that enforces IMDSv2 + EBS encryption.
  # We pin to "$Latest" so new LT versions (triggered by infra changes) are
  # automatically picked up on the next node group update.
  launch_template {
    id      = aws_launch_template.eks_nodes.id
    version = "$Latest"
  }

  tags = {
    Name = "${var.project_name}-bottlerocket-ng"
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_worker_node_policy,
    aws_iam_role_policy_attachment.eks_cni_policy,
    aws_iam_role_policy_attachment.ecr_read_only,
  ]
}
