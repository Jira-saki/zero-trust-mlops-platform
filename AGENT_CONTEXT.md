# Project Context & Agent Instructions: Zero-Trust AI/MLOps Platform (AWS EKS)

## 1. Project Overview & Objective
- **Repository:** `zero-trust-mlops-platform`
- **Role & Purpose:** Production-grade DevSecOps & Cloud Security portfolio demonstrating Defense-in-Depth, AWS Security Guardrails, eBPF micro-segmentation, and automated runtime self-healing for AI/ML inference workloads on **Amazon EKS**.
- **Deployment Strategy:** **Ephemeral Lab (IaC-driven)**. Infrastructure must be cleanly provisioned via `terraform apply` and completely torn down via `terraform destroy` without manual console cleanup or permission lockouts.
- **Current Stage:** Transitioning from a completed local KVM/Cilium prototype (`manifests/03-mlops-core/`) to AWS EKS using Terraform and Kubernetes manifests (`docs/eks-architecture-diagram.png`).

---

## 2. Target Architecture & Tech Stack

### A. Infrastructure as Code (`terraform/`)
1. **Networking (`vpc.tf`):**
   - Custom VPC (`10.0.0.0/16`) across 2 Availability Zones (Public & Private Subnets) with required EKS subnet tags (`kubernetes.io/role/elb = 1` on public, `kubernetes.io/role/internal-elb = 1` on private).
   - **FinOps Rule:** Strictly **1 NAT Gateway** (`single_nat_gateway = true`) to minimize lab costs.
   - **S3 Gateway VPC Endpoint** associated with private route tables so EKS pod traffic to S3 stays entirely on the AWS private backbone.
   - **VPC Flow Logs** enabled with a 7-day CloudWatch retention to satisfy security compliance scans.
2. **Storage & Data Perimeter (`s3-guardrails.tf`):**
   - Private S3 Bucket storing ML model artifacts (`model.joblib`).
   - Enable SSE-S3 (or KMS) encryption, Block All Public Access, and **`force_destroy = true`** (mandatory for clean teardown).
   - **Data Perimeter Bucket Policy:** Explicitly `Deny` `s3:*` requests unless traffic originates from our VPC Endpoint (`aws:SourceVpce`) **OR** comes from the Terraform deployer (`data.aws_caller_identity.current.arn`) to prevent Terraform lockout during `apply`/`destroy`.
3. **Identity & Access (`iam-irsa.tf`):**
   - EKS OIDC Provider for IRSA (IAM Roles for Service Accounts).
   - **IAM Permission Boundary** policy capping maximum privileges for workload roles.
   - **IRSA Role** bound to `ServiceAccount: kserve-sa` in namespace `kserve`, granting least-privilege (`s3:GetObject`, `s3:ListBucket`) scoped strictly to the model S3 bucket.
4. **Compute (`eks.tf`):**
   - Amazon EKS Cluster (v1.30+) with Control Plane Audit Logging enabled (`api`, `audit`, `authenticator`).
   - EKS Managed Node Group (Bottlerocket OS, `t3.medium` or `t3.large`, `desired_size = 2`, `min_size = 2`, `max_size = 3`) in private subnets.
   - **Node Hardening:** Enforce **IMDSv2** (`http_tokens = "required"`, `http_put_response_hop_limit = 1`) via launch template/metadata options to prevent compromised containers from stealing EC2 node IAM credentials.

### B. Kubernetes Workloads & In-Cluster Security (`manifests/`)
1. **Model Serving (`manifests/01-kserve/`):**
   - **KServe** installed in **`RawDeployment` mode** (no Knative or Istio overhead).
   - Namespace `kserve` labeled with Pod Security Standards (`pod-security.kubernetes.io/enforce: restricted`).
   - `ServiceAccount` (`kserve-sa`) annotated with the IRSA Role ARN.
   - `InferenceService` using `sklearnserver` pulling `s3://<bucket-name>/sklearn-iris/` via `storage-initializer`.
2. **Network Security (`manifests/02-cilium/`):**
   - **Cilium** deployed via Helm in **CNI Chaining mode** on top of AWS VPC CNI, with **Hubble** enabled.
   - `CiliumNetworkPolicy` enforcing **Default-Deny** in the `kserve` namespace, allowing egress *only* to CoreDNS (UDP/TCP 53) and AWS S3/HTTPS endpoints (TCP 443).
3. **Runtime Detection & Self-Healing (`manifests/04-falco-talon/`):**
   - **Falco** (using `modern_ebpf` driver) monitoring syscalls in the `kserve` namespace.
   - **Falco Talon** configured to detect `Terminal shell in container` (simulated RCE/compromise) in `kserve` and immediately execute `kubernetes:terminate` on the offending pod, triggering automatic KServe/Deployment self-healing.

---

## 3. Target Repository Structure

```text
zero-trust-mlops-platform/
├── AGENT_CONTEXT.md            # This instruction file
├── README.md                   # Portfolio documentation
├── docs/                       # Architecture diagrams & security evidence screenshots
│   └── eks-architecture-diagram.png
├── terraform/                  # AWS Infrastructure & Security Guardrails
│   ├── versions.tf             # Terraform & AWS provider version constraints
│   ├── variables.tf            # Input variables (region, cluster_name, etc.)
│   ├── outputs.tf              # VPC ID, S3 Bucket name, EKS Cluster name, IRSA Role ARN
│   ├── vpc.tf                  # VPC, Subnets, 1x NAT Gateway, S3 Gateway Endpoint, Flow Logs
│   ├── s3-guardrails.tf        # S3 Bucket, Encryption, Data Perimeter Bucket Policy
│   ├── iam-irsa.tf             # OIDC Provider, Permission Boundary, KServe IRSA Role
│   └── eks.tf                  # EKS Cluster, Audit Logs, Managed Node Group (IMDSv2)
└── manifests/                  # Kubernetes & Security Add-on configurations
    ├── 01-kserve/              # Namespace (PSS: Restricted), ServiceAccount (IRSA), InferenceService
    ├── 02-cilium/              # Helm values (CNI chaining) & CiliumNetworkPolicy YAML
    ├── 03-mlops-core/          # Existing local prototype manifests (MinIO + MLflow)
    └── 04-falco-talon/         # Falco & Falco Talon Helm values & self-healing rules
```

---

## 4. Non-Negotiable Engineering & FinOps Guardrails
When generating or modifying code, you MUST strictly adhere to these rules:
1. **FinOps Cost Control:** Never provision multi-AZ NAT Gateways (use `single_nat_gateway = true` or 1 explicit NAT Gateway). Use `t3.medium` or `t3.large` instances. Avoid unnecessary AWS LoadBalancers where `kubectl port-forward` suffices for testing.
2. **No S3 Lockouts:** Any S3 Bucket Policy using `Deny` with `StringNotEquals` on `aws:SourceVpce` MUST include a condition exempting `data.aws_caller_identity.current.arn` (`aws:PrincipalArn`) so the local user can run `terraform apply` and `terraform destroy`.
3. **Zero Static Credentials:** Never hardcode AWS Access Keys or Secret Keys anywhere in Terraform, YAML, or Python scripts. Use IRSA exclusively for pod-to-S3 authentication.
4. **Clean Teardown:** Always set `force_destroy = true` on S3 buckets and avoid creating unmanaged AWS resources outside Terraform state.
5. **Code Quality & Security Scanning:** After writing or editing any Terraform file, you MUST run `terraform fmt -recursive`, `terraform validate`, and `trivy config .` (or `checkov -d .` if installed) in the terminal to fix syntax or security misconfigurations before concluding your turn.

---

## 5. Step-by-Step Execution Workflow
Do NOT generate the entire repository in one shot. Build and verify **one module at a time** in the exact dependency order below, pausing after each step for human architectural review:

- **Step 1:** Initialize `terraform/versions.tf`, `terraform/variables.tf`, `terraform/outputs.tf`, and implement **`terraform/vpc.tf`** (VPC + 1 NAT GW + S3 Gateway Endpoint + VPC Flow Logs). Validate and scan.
- **Step 2:** Implement **`terraform/s3-guardrails.tf`** (Encrypted S3 Bucket + Data Perimeter Policy with deployer exemption). Validate and scan.
- **Step 3:** Implement **`terraform/eks.tf`** (EKS Cluster + Control Plane Logs + Bottlerocket Managed Node Group with IMDSv2 hop limit = 1). Validate and scan.
- **Step 4:** Implement **`terraform/iam-irsa.tf`** (OIDC Provider + Permission Boundary + `kserve-sa` IRSA Role). Validate and scan.
- **Step 5:** Generate **`manifests/01-kserve/`** (`Namespace` with PSS Restricted + `ServiceAccount` + `InferenceService` RawDeployment).
- **Step 6:** Generate **`manifests/02-cilium/`** (Helm values for AWS VPC CNI chaining + Default-Deny `CiliumNetworkPolicy`).
- **Step 7:** Generate **`manifests/04-falco-talon/`** (Falco + Falco Talon Helm values and `kubernetes:terminate` rule for shell detection in `kserve`).