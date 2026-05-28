# ─── General ───────────────────────────────────────────────────────────────
variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "eu-west-2"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "dev"
}

variable "aws_account_id" {
  description = "Your 12-digit AWS account ID"
  type        = string
}

# ─── Network ───────────────────────────────────────────────────────────────
variable "vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

variable "public_subnet_cidrs" {
  type    = list(string)
  default = ["10.0.1.0/24", "10.0.2.0/24"]
}

variable "private_subnet_cidrs" {
  type    = list(string)
  default = ["10.0.3.0/24", "10.0.4.0/24"]
}

variable "availability_zones" {
  type    = list(string)
  default = ["eu-west-2a", "eu-west-2b"]
}

# ─── Compute ───────────────────────────────────────────────────────────────
variable "bastion_instance_type" {
  type    = string
  default = "t3.micro"
}

variable "bastion_ami_id" {
  type    = string
  default = "ami-0eb260c4d5475b901"
}

# ─── Security & Alerting ───────────────────────────────────────────────────
variable "alert_email" {
  description = "Email to receive security alerts"
  type        = string
}

variable "billing_alarm_threshold" {
  description = "USD monthly spend threshold for billing alarm"
  type        = number
  default     = 10
}
