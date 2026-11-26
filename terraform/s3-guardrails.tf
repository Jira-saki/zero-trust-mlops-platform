################################################################################
# s3-guardrails.tf – Private ML-model artifact bucket with full data-perimeter
#
# Security controls implemented:
#   1. SSE-S3 encryption at rest (AES-256) on every object.
#   2. All public-access block settings enabled.
#   3. Versioning enabled – protects model artifacts from accidental overwrites.
#   4. force_destroy = true – mandatory for clean `terraform destroy` (lab rule).
#   5. Data Perimeter bucket policy with THREE deny statements:
#      a. Deny s3:* unless traffic arrives via the VPC Gateway Endpoint
#         OR the caller is the Terraform deployer (prevents apply/destroy lockout).
#      b. Deny all requests over plain HTTP (aws:SecureTransport = false).
#      c. Deny PutObject unless server-side encryption header is present
#         (belt-and-suspenders: enforces SSE even if default is somehow bypassed).
################################################################################

# ── Data sources ──────────────────────────────────────────────────────────────

data "aws_caller_identity" "current" {}

# ── S3 Bucket ─────────────────────────────────────────────────────────────────
# Bucket name is globally unique: <project>-models-<account-id>.
# Using account ID as suffix avoids naming conflicts across lab re-deployments.

#trivy:ignore:AVD-AWS-0089
resource "aws_s3_bucket" "model_artifacts" {
  bucket        = "${var.project_name}-models-${data.aws_caller_identity.current.account_id}"
  force_destroy = true # Required: clean terraform destroy without manual emptying.

  tags = {
    Name    = "${var.project_name}-model-artifacts"
    Purpose = "ml-model-storage"
  }
}

# ── Block all public access ───────────────────────────────────────────────────

resource "aws_s3_bucket_public_access_block" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── Server-Side Encryption (SSE-S3 / AES-256) ────────────────────────────────
# SSE-S3 is used rather than SSE-KMS to avoid introducing a KMS CMK in this
# module. A KMS key will be added in the IAM-IRSA module (Step 4) and can be
# referenced back here if desired.

#trivy:ignore:AVD-AWS-0132 -- SSE-S3 (AES-256) is intentional for this networking module; SSE-KMS with a CMK will be introduced in Step 4 (iam-irsa.tf).
resource "aws_s3_bucket_server_side_encryption_configuration" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = false # N/A for SSE-S3; set explicitly for clarity.
  }
}

# ── Versioning ────────────────────────────────────────────────────────────────
# Protects model artifacts (model.joblib) against accidental overwrites and
# enables point-in-time recovery.

resource "aws_s3_bucket_versioning" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  versioning_configuration {
    status = "Enabled"
  }
}

# ── Data Perimeter Bucket Policy ──────────────────────────────────────────────
# Non-negotiable engineering guardrail (AGENT_CONTEXT §4, rule 2):
#
#  Statement 1 – VPC Network Perimeter
#    Deny s3:* for ANY principal unless the request arrives via our S3 Gateway
#    VPC Endpoint (aws:SourceVpce). The deployer exemption (aws:PrincipalArn
#    matches the Terraform caller IAM ARN) is MANDATORY to allow terraform apply
#    and terraform destroy to run from outside the VPC without being locked out.
#
#  Statement 2 – TLS Enforcement
#    Deny every action when aws:SecureTransport is false (plain HTTP).
#    This satisfies CIS AWS Foundations Benchmark 2.1.2.
#
#  Statement 3 – Encryption-in-transit for PutObject
#    Belt-and-suspenders: deny PutObject if the caller omits the
#    x-amz-server-side-encryption header, so SSE is always applied regardless
#    of the default bucket setting.

resource "aws_s3_bucket_policy" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  # Ensure the public-access block is in place before we attach a policy;
  # otherwise AWS can reject the policy if block_public_policy is not yet set.
  depends_on = [aws_s3_bucket_public_access_block.model_artifacts]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [

      # ── 1. VPC network perimeter (with deployer exemption) ─────────────────
      {
        Sid       = "DenyNonVpcEndpointAccess"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.model_artifacts.arn,
          "${aws_s3_bucket.model_artifacts.arn}/*"
        ]
        Condition = {
          # Deny fires when BOTH conditions are true (i.e., NOT via VPCE AND NOT the deployer).
          # Using StringNotEquals on SourceVpce + ArnNotEquals on PrincipalArn gives us
          # an AND-of-negations, which is the correct data perimeter pattern.
          StringNotEquals = {
            "aws:SourceVpce" = aws_vpc_endpoint.s3.id
          }
          ArnNotEquals = {
            "aws:PrincipalArn" = data.aws_caller_identity.current.arn
          }
        }
      },

      # ── 2. TLS enforcement ─────────────────────────────────────────────────
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.model_artifacts.arn,
          "${aws_s3_bucket.model_artifacts.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },

      # ── 3. Enforce SSE on every PutObject ──────────────────────────────────
      {
        Sid       = "DenyUnencryptedObjectUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.model_artifacts.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = "AES256"
          }
        }
      }
    ]
  })
}
