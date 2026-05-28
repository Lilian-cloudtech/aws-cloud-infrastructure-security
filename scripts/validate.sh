#!/bin/bash
# validate.sh — Validates deployed Secure VPC Architecture resources
# Usage: ./scripts/validate.sh [region]
# Author: Lilian Okigweh | github.com/Lilian-cloudtech

set -e

REGION=${1:-eu-west-2}
PASS="✅"
FAIL="❌"
INFO="ℹ️ "

echo ""
echo "══════════════════════════════════════════════"
echo "  Secure VPC Architecture — Validation Script"
echo "  Region: $REGION"
echo "══════════════════════════════════════════════"
echo ""

# ── Find VPC ───────────────────────────────────────────────────────────────
echo "[ 1 ] Checking VPC..."
VPC_ID=$(aws ec2 describe-vpcs \
  --filters "Name=tag:Project,Values=secure-vpc-architecture" \
  --query "Vpcs[0].VpcId" \
  --output text \
  --region "$REGION")

if [ "$VPC_ID" == "None" ] || [ -z "$VPC_ID" ]; then
  echo "$FAIL VPC not found. Has the stack been deployed?"
  exit 1
fi
echo "$PASS VPC found: $VPC_ID"

# ── DNS Settings ───────────────────────────────────────────────────────────
echo ""
echo "[ 2 ] Checking VPC DNS settings..."
DNS_SUPPORT=$(aws ec2 describe-vpc-attribute \
  --vpc-id "$VPC_ID" \
  --attribute enableDnsSupport \
  --query "EnableDnsSupport.Value" \
  --output text \
  --region "$REGION")

DNS_HOSTNAMES=$(aws ec2 describe-vpc-attribute \
  --vpc-id "$VPC_ID" \
  --attribute enableDnsHostnames \
  --query "EnableDnsHostnames.Value" \
  --output text \
  --region "$REGION")

[ "$DNS_SUPPORT" == "True" ] && echo "$PASS DNS Support enabled" || echo "$FAIL DNS Support not enabled"
[ "$DNS_HOSTNAMES" == "True" ] && echo "$PASS DNS Hostnames enabled" || echo "$FAIL DNS Hostnames not enabled"

# ── Subnets ────────────────────────────────────────────────────────────────
echo ""
echo "[ 3 ] Checking subnets..."
SUBNET_COUNT=$(aws ec2 describe-subnets \
  --filters "Name=vpc-id,Values=$VPC_ID" \
  --query "length(Subnets)" \
  --output text \
  --region "$REGION")

if [ "$SUBNET_COUNT" -ge 4 ]; then
  echo "$PASS $SUBNET_COUNT subnets found (expected 4)"
else
  echo "$FAIL Only $SUBNET_COUNT subnets found (expected 4 — 2 public, 2 private)"
fi

# ── NAT Gateway ────────────────────────────────────────────────────────────
echo ""
echo "[ 4 ] Checking NAT Gateway..."
NAT_STATE=$(aws ec2 describe-nat-gateways \
  --filter "Name=vpc-id,Values=$VPC_ID" \
  --query "NatGateways[0].State" \
  --output text \
  --region "$REGION")

[ "$NAT_STATE" == "available" ] && echo "$PASS NAT Gateway is active (state: $NAT_STATE)" || echo "$FAIL NAT Gateway state: $NAT_STATE"

# ── Internet Gateway ───────────────────────────────────────────────────────
echo ""
echo "[ 5 ] Checking Internet Gateway..."
IGW_ID=$(aws ec2 describe-internet-gateways \
  --filters "Name=attachment.vpc-id,Values=$VPC_ID" \
  --query "InternetGateways[0].InternetGatewayId" \
  --output text \
  --region "$REGION")

[ "$IGW_ID" != "None" ] && echo "$PASS Internet Gateway attached: $IGW_ID" || echo "$FAIL No Internet Gateway attached"

# ── Security Groups ────────────────────────────────────────────────────────
echo ""
echo "[ 6 ] Checking Security Groups..."
SG_COUNT=$(aws ec2 describe-security-groups \
  --filters "Name=vpc-id,Values=$VPC_ID" \
  --query "length(SecurityGroups)" \
  --output text \
  --region "$REGION")

echo "$INFO $SG_COUNT security groups found in VPC"

# Check no SG has port 22 open to 0.0.0.0/0
OPEN_SSH=$(aws ec2 describe-security-groups \
  --filters \
    "Name=vpc-id,Values=$VPC_ID" \
    "Name=ip-permission.from-port,Values=22" \
    "Name=ip-permission.cidr,Values=0.0.0.0/0" \
  --query "length(SecurityGroups)" \
  --output text \
  --region "$REGION")

[ "$OPEN_SSH" == "0" ] && echo "$PASS No security groups with SSH (22) open to 0.0.0.0/0" || echo "$FAIL $OPEN_SSH security group(s) have SSH open to the internet!"

# ── Bastion ────────────────────────────────────────────────────────────────
echo ""
echo "[ 7 ] Checking Bastion Host..."
BASTION_ID=$(aws ec2 describe-instances \
  --filters \
    "Name=vpc-id,Values=$VPC_ID" \
    "Name=tag:Name,Values=*bastion*" \
    "Name=instance-state-name,Values=running" \
  --query "Reservations[0].Instances[0].InstanceId" \
  --output text \
  --region "$REGION")

if [ "$BASTION_ID" != "None" ] && [ -n "$BASTION_ID" ]; then
  echo "$PASS Bastion running: $BASTION_ID"
  echo "$INFO To connect: aws ssm start-session --target $BASTION_ID --region $REGION"
else
  echo "$FAIL Bastion host not found or not running"
fi

echo ""
echo "══════════════════════════════════════════════"
echo "  Validation complete"
echo "══════════════════════════════════════════════"
echo ""
