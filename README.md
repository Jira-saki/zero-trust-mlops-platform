# Zero-Trust AI & MLOps Platform (Kubernetes & AWS EKS)

A security-first, production-aligned **DevSecOps & Cloud Security Platform** designed to protect AI/ML inference workloads using **Defense-in-Depth**, **eBPF Micro-Segmentation (Cilium)**, **Automated Runtime Self-Healing (Falco + Falco Talon)**, and **AWS Security Guardrails**.

Originally validated as a local cloud-parity prototype (KVM + Cilium + Chainguard + MinIO) and now architected for **Amazon EKS** using Infrastructure as Code (**Terraform**) aligned with **AWS Certified Security - Specialty (SCS)** best practices.

---

## 🏗️ Architecture & Data Flow

### 1. Local Cloud-Parity Prototype (KVM + Cilium eBPF)
Validates metadata control plane vs. artifact data plane isolation, distroless supply-chain hardening, and safe model serialization locally before cloud deployment.

```mermaid
flowchart LR
    subgraph Client["💻 Local Workstation / Training Client"]
        Script["test_mlflow_minio.py<br/>(scikit-learn + skops)"]
    end

    subgraph K8s["☸️ Kubernetes Cluster (v1.30 + Cilium eBPF)"]
        subgraph MLOps["Namespace: mlops"]
            MLflow["📊 MLflow Tracking Server<br/>(Port 5000)"]
            MinIO["🗄️ MinIO S3 Storage<br/>(Chainguard Hardened | Port 9000)"]
        end

        subgraph Storage["Dynamic Storage (local-path)"]
            DB_PVC[("mlflow-db-pvc<br/>(SQLite Metadata)")]
            S3_PVC[("minio-pvc<br/>(s3://mlflow-artifacts)")]
        end
    end

    Script -- "1. Log Params & Metrics (HTTP)" --> MLflow
    MLflow -- "Persist Metadata" --> DB_PVC
    Script -- "2. Upload Model Artifact (S3 API)" --> MinIO
    MinIO -- "Persist Artifacts" --> S3_PVC
    Cilium["🛡️ Cilium NetworkPolicy (eBPF)"] -. "Enforces Least-Privilege Traffic" .- MLOps
```

### 2. Production Cluster Architecture (AWS EKS + Zero-Trust & Self-Healing)
![Production Cluster Architecture](docs/eks-architecture-diagram.png)

---

## 🛡️ Defense-in-Depth Security Controls

| Security Layer | Implementation | Threat Mitigated |
|---|---|---|
| **Supply Chain & CI/CD** | Trivy & Checkov IaC/Image scanning + Chainguard Distroless images (`zero-CVE`) | Vulnerable dependencies, IaC misconfigurations, and container shell bloat |
| **Network & Data Perimeter** | S3 Gateway Endpoint + VPC Interface Endpoints (ECR/STS) + Strict S3 Bucket Policy (`aws:SourceVpce`) | Model weight exfiltration over the public internet or from unauthorized networks |
| **Identity & Node Hardening** | IRSA (short-lived STS tokens), IAM Permission Boundaries, Bottlerocket OS, & **IMDSv2 (`Hop Limit = 1`)** | Static credential leakage and SSRF/container escape attacks stealing EC2 node IAM roles |
| **In-Cluster Micro-Segmentation** | Cilium CNI Chaining + `CiliumNetworkPolicy` (Default-Deny) + Pod Security Standards (`Restricted`) | Unauthorized lateral movement across namespaces and rogue egress connections |
| **Runtime Self-Healing** | **Falco** (eBPF syscall detection) + **Falco Talon** (`kubernetes:terminate`) + KServe `RawDeployment` | Real-time RCE / container shell spawning — compromised pods are terminated and replaced automatically |
| **AWS Control Plane Detection** | **Amazon GuardDuty** (EKS Audit & Runtime Monitoring) + EventBridge + Lambda | Unauthorized AWS API calls, privilege escalation, and control-plane anomalies |

---

## ☁️ Local Prototype to AWS EKS Migration Matrix

| Layer | Local Prototype | AWS EKS Production | FinOps & Architecture Notes |
|---|---|---|---|
| **Compute & OS** | kubeadm (v1.30) on KVM | Amazon EKS (Bottlerocket / Managed Nodes) | Ephemeral Terraform deployment (`apply` / `destroy`) to minimize lab spend |
| **CNI & Network Policy** | Cilium eBPF + Hubble | Cilium CNI Chaining + Hubble | Native AWS VPC IP routing paired with L3/L4/L7 eBPF policy enforcement |
| **Artifact Storage** | MinIO (`cgr.dev/chainguard/minio`) | Amazon S3 (`force_destroy = true`) | SSE-S3/KMS encryption, Block Public Access, & VPC Endpoint Data Perimeter |
| **Authentication** | Kubernetes Secret (`minio-creds`) | IRSA + IAM Permission Boundaries | Zero hardcoded AWS credentials inside pods or repositories |
| **Model Serving** | Local MLflow Smoke Test | KServe (`RawDeployment` mode) | Eliminates Knative/Istio overhead; pulls model artifacts directly from S3 |
| **Runtime Response** | Preventive (Distroless image) | Detective & Responsive (Falco + Talon) | Sub-second kernel detection with automated pod termination & recovery |

---

## 📂 Repository Structure

```text
zero-trust-mlops-platform/
├── AGENT_CONTEXT.md                # Architectural blueprint & guardrails for AI-assisted IaC development
├── docs/                           # Architecture diagrams & security verification evidence
│   └── eks-architecture-diagram.png
├── terraform/                      # AWS Infrastructure & Security Guardrails (IaC)
│   ├── versions.tf                 # Terraform & AWS provider constraints
│   ├── variables.tf                # Input variables (region, cluster_name, etc.)
│   ├── outputs.tf                  # VPC ID, S3 Bucket, EKS Cluster, & IRSA Role outputs
│   ├── vpc.tf                      # VPC, Public/Private Subnets, 1x NAT GW, S3 Gateway Endpoint
│   ├── s3-guardrails.tf            # Encrypted S3 Bucket & Data Perimeter Bucket Policy
│   ├── iam-irsa.tf                 # OIDC Provider, Permission Boundary, & KServe IRSA Role
│   └── eks.tf                      # EKS Cluster, Audit Logs, & Hardened Node Group (IMDSv2)
├── manifests/                      # Kubernetes Workloads & Security Add-ons
│   ├── 01-kserve/                  # Namespace (PSS: Restricted), ServiceAccount (IRSA), InferenceService
│   ├── 02-cilium/                  # Cilium CNI chaining values & Default-Deny CiliumNetworkPolicy
│   ├── 03-mlops-core/              # Local prototype manifests (MinIO + MLflow)
│   └── 04-falco-talon/             # Falco eBPF & Falco Talon automated remediation rules
├── scripts/
│   └── test_mlflow_minio.py        # Local prototype smoke test script (scikit-learn + skops)
└── README.md
```

---

## 🚀 Deployment & Verification Workflow

### Part A: Local Prototype Verification (Completed)
Deploy the local storage, Chainguard MinIO, and MLflow stack to validate safe `skops` serialization:

```bash
kubectl apply -f manifests/03-mlops-core/mlops-core.yaml
kubectl port-forward -n mlops svc/mlflow 5000:5000 &
kubectl port-forward -n mlops svc/minio 9000:9000 &

python3 -m venv .venv && source .venv/bin/activate
pip install mlflow-skinny boto3 scikit-learn pandas skops
python scripts/test_mlflow_minio.py
```

### Part B: AWS EKS Zero-Trust Deployment (Ephemeral Lab)
1. **Provision Infrastructure & Security Guardrails:**
   ```bash
   cd terraform
   terraform init && terraform validate
   trivy config .
   terraform apply
   aws eks update-kubeconfig --region <aws-region> --name <cluster-name>
   ```
2. **Deploy Security Stack & KServe (`RawDeployment`):**
   - Install **Cilium** (CNI chaining + Hubble) and apply `manifests/02-cilium/` (`Default-Deny`).
   - Upload model artifact to S3 and deploy `manifests/01-kserve/` (`InferenceService` using IRSA).
   - Install **Falco + Falco Talon** (`manifests/04-falco-talon/`).
3. **Simulate Container Compromise & Verify Self-Healing:**
   ```bash
   # Simulate RCE / unauthorized shell spawn inside the KServe predictor pod
   kubectl exec -it -n kserve <kserve-predictor-pod> -- /bin/sh
   # Expected: Falco detects shell -> Falco Talon terminates pod -> KServe auto-heals from S3
   ```
4. **FinOps Teardown:**
   ```bash
   kubectl delete -f manifests/01-kserve/
   cd terraform && terraform destroy
   ```

---

## 🗺️ Project Roadmap

- [x] **Phase 1:** Local Prototype Core _(Dynamic Storage, MinIO S3, MLflow Tracking)_
- [x] **Phase 2:** Supply Chain Hardening _(Chainguard distroless MinIO image & safe `skops` serialization)_
- [x] **Phase 3:** AWS EKS Architecture & IaC Blueprint _(`eks-architecture-diagram.png` & `AGENT_CONTEXT.md`)_
- [ ] **Phase 4:** Terraform AWS Infrastructure & Guardrails _(`vpc.tf`, `s3-guardrails.tf`, `iam-irsa.tf`, `eks.tf`)_
- [ ] **Phase 5:** EKS Workloads & Zero-Trust Enforcement _(Cilium CNI Chaining, Default-Deny policies, & KServe `RawDeployment` via IRSA)_
- [ ] **Phase 6:** Runtime Self-Healing & Evidence Capture _(Falco + Falco Talon compromise test, Hubble flow captures, & FinOps `terraform destroy`)_