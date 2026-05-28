# 🔐 AWS Cloud Infrastructure & Security Platform

![AWS](https://img.shields.io/badge/AWS-Advanced-orange?logo=amazonaws)
![Terraform](https://img.shields.io/badge/IaC-Terraform-purple?logo=terraform)
![CloudFormation](https://img.shields.io/badge/IaC-CloudFormation-red?logo=amazonaws)
![GuardDuty](https://img.shields.io/badge/Security-GuardDuty-critical?logo=amazonaws)
![Status](https://img.shields.io/badge/Status-Production--Ready-brightgreen)

A production-grade AWS platform combining secure multi-AZ infrastructure with a fully automated threat detection, risk scoring and alerting system. Built entirely with infrastructure-as-code and designed around real-world security principles drawn from postgraduate research into AWS misconfiguration risks.

> This project implements the **GuardDuty-Integrated Weighted Risk Framework** from the dissertation: *"Novice-Induced AWS Misconfigurations: Organisational Risks for SMEs"* — Lilian Okigweh, Northumbria University, 2026.

---

## 🏗️ What This Project Builds

```
Internet
    │
    ▼
Internet Gateway
    │
┌───▼─────────────────────────────────────────────────┐
│                  VPC (10.0.0.0/16)                  │
│                                                     │
│  PUBLIC SUBNETS (AZ-a, AZ-b)                        │
│  ┌─────────────┐        ┌─────────────────────┐     │
│  │ Bastion Host│        │     NAT Gateway     │     │
│  │ (SSM only)  │        │                     │     │
│  └──────┬──────┘        └──────────┬──────────┘     │
│         │                          │                │
│  PRIVATE SUBNETS (AZ-a, AZ-b)      │                │
│  ┌──────▼──────────────────────────▼──────────┐     │
│  │   App Servers (EC2)    │   RDS PostgreSQL  │     │
│  └─────────────────────────────────────────────┘    │
│                                                     │
│  SECURITY LAYER                                     │
│  ┌──────────────────────────────────────────────┐   │
│  │ GuardDuty → EventBridge → Lambda Risk Scorer │   │
│  │ CloudTrail → CloudWatch → SNS Alerts         │   │
│  │ IAM Access Analyzer → Audit Reports          │   │
│  └──────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────┘
```

---

## 🔑 Key Features

| Feature | Detail |
|---|---|
| Multi-AZ VPC | Public/private subnets across 2 availability zones |
| Zero SSH Exposure | Bastion host accessed exclusively via SSM Session Manager |
| Layered Security Groups | ALB → App → RDS chain, least-privilege rules |
| GuardDuty | Continuous threat detection across CloudTrail, DNS and VPC flow logs |
| Weighted Risk Scoring | Lambda function scoring findings by severity, category and resource type |
| CloudTrail | Full API audit logging, multi-region, log file validation enabled |
| CloudWatch Alarms | Root usage, unauthorised API calls, MFA-less logins, billing threshold |
| IAM Access Analyzer | Detects overly permissive policies and external resource access |
| IaC | 100% Terraform + CloudFormation equivalent — no manual console clicks |

---

## 📁 Repository Structure

```
aws-cloud-infrastructure-security/
│
├── README.md
│
├── terraform/
│   ├── main.tf                  # Provider config and backend
│   ├── variables.tf             # All input variables
│   ├── outputs.tf               # Key outputs (VPC ID, endpoints, etc.)
│   │
│   ├── vpc/
│   │   ├── vpc.tf               # VPC, subnets, IGW, NAT Gateway
│   │   ├── routing.tf           # Route tables and associations
│   │   └── bastion.tf           # Bastion EC2 + SSM IAM role
│   │
│   └── security/
│       ├── security_groups.tf   # ALB, App, RDS, Bastion SGs + NACLs
│       ├── guardduty.tf         # GuardDuty + EventBridge + Lambda
│       ├── cloudtrail.tf        # CloudTrail + S3 + CloudWatch logs
│       ├── cloudwatch.tf        # Alarms + metric filters
│       ├── sns.tf               # SNS topic + email subscription
│       └── iam_analyzer.tf      # IAM Access Analyzer
│
├── cloudformation/
│   └── full-stack.yaml          # CloudFormation equivalent of entire stack
│
├── lambda/
│   └── risk_scorer.py           # GuardDuty finding risk scorer (Python)
│
├── scripts/
│   ├── validate.sh              # Post-deploy validation via AWS CLI
│   └── audit_iam.py             # IAM permission audit script
│
├── docs/
│   └── risk-framework.md        # Weighted risk scoring methodology
│
└── screenshots/                 # Add your deployment screenshots here
    └── README.md
```

---

## 🎓 Dissertation — Risk Framework

This project implements a real academic research output. The Lambda risk scorer maps every GuardDuty finding to a weighted score:

```
Risk Score = (Severity × 0.5) + (Category × 0.3) + (Resource Type × 0.2)
```

| Factor | Weight | Rationale |
|---|---|---|
| Severity | 50% | Primary indicator of immediate threat |
| Finding Category | 30% | Persistence/PrivEsc more dangerous than Recon |
| Resource Type | 20% | IAM/RDS breach higher impact than EC2 |

**Example — S3 Public Access Misconfiguration:**

| Factor | Score |
|---|---|
| Severity | HIGH (8) |
| Category | Policy (6) |
| Resource | S3Bucket (8) |
| **Weighted Score** | **7.4 / 10 — HIGH RISK** |

---

## 🚨 Real-World Misconfiguration Case Study

During development, a CloudFront distribution returned `403 AccessDenied` on all requests.

**Root Cause 1 — Leading slash in Default Root Object**
```
Wrong:   /index.html    →  CloudFront requests //index.html from S3 → 403
Correct:  index.html    →  CloudFront requests /index.html from S3  → 200
```

**Root Cause 2 — Insecure S3 bucket policy**
```json
// WRONG — exposes bucket to public internet
{ "Principal": "*", "Action": "s3:GetObject" }

// CORRECT — CloudFront OAC only
{
  "Principal": { "Service": "cloudfront.amazonaws.com" },
  "Action": "s3:GetObject",
  "Condition": {
    "StringEquals": {
      "AWS:SourceArn": "arn:aws:cloudfront::ACCOUNT:distribution/ID"
    }
  }
}
```

This exact misconfiguration pattern is documented in the dissertation as a Tier 2 SME risk (weighted score 7.4/10).

---

## 🔒 Security Design Decisions

| Decision | Reason |
|---|---|
| SSM instead of SSH | No port 22 exposure, no key management overhead |
| IMDSv2 required on EC2 | Prevents SSRF-based metadata attacks |
| S3 bucket for CloudTrail encrypted + versioned | Tamper-evident audit trail |
| NACLs + Security Groups | Defence in depth — stateless + stateful filtering |
| No hardcoded credentials | IAM roles with instance profiles throughout |
| Log file validation on CloudTrail | Detects if logs have been tampered with |

---

## 🚀 Deployment

### Prerequisites
- AWS CLI configured (`aws configure`)
- Terraform >= 1.3.0
- Python 3.12 (for Lambda and scripts)

### Deploy with Terraform

```bash
git clone https://github.com/Lilian-cloudtech/aws-cloud-infrastructure-security.git
cd aws-cloud-infrastructure-security/terraform

cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars — set your alert_email, aws_account_id

terraform init
terraform plan
terraform apply
```

### Confirm SNS Subscription
Check your email and click **Confirm subscription** to activate security alerts.

### Validate Deployment

```bash
chmod +x scripts/validate.sh
./scripts/validate.sh
```

### Run IAM Audit

```bash
python scripts/audit_iam.py --output iam-report.json
```

### Destroy When Done

```bash
terraform destroy
```

---

## 💰 Cost Awareness

| Resource | Cost |
|---|---|
| NAT Gateway | ~$0.045/hr — destroy after testing |
| GuardDuty | Free for 30 days, ~$1-4/month after |
| CloudTrail | First trail free |
| EC2 t3.micro | Free Tier eligible |
| RDS t3.micro | Free Tier eligible |
| Lambda | Free Tier (1M requests/month) |

> **Always run `terraform destroy` after testing to avoid NAT Gateway charges.**

---

## 📚 AWS Services Used

`VPC` `EC2` `RDS` `IAM` `NAT Gateway` `Internet Gateway` `Security Groups` `NACLs`
`GuardDuty` `EventBridge` `Lambda` `CloudTrail` `CloudWatch` `SNS` `IAM Access Analyzer`
`Systems Manager` `S3` `Terraform` `CloudFormation`

---

## 👩‍💻 Author

**Lilian Okigweh** — AWS Cloud Engineer | MSc Computing (Cybersecurity & Technology)
[pmnn.co.uk](https://pmnn.co.uk) | [GitHub](https://github.com/Lilian-cloudtech) | [LinkedIn](https://linkedin.com/in/lilian-okigweh)

> Part of a two-project AWS portfolio. See also: [aws-devops-data-platform](https://github.com/Lilian-cloudtech/aws-devops-data-platform)
