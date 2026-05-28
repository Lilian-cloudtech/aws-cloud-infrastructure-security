output "vpc_id" {
  value       = aws_vpc.main.id
  description = "VPC ID"
}

output "public_subnet_ids" {
  value       = aws_subnet.public[*].id
  description = "Public subnet IDs"
}

output "private_subnet_ids" {
  value       = aws_subnet.private[*].id
  description = "Private subnet IDs"
}

output "nat_gateway_public_ip" {
  value       = aws_eip.nat.public_ip
  description = "NAT Gateway public IP"
}

output "bastion_instance_id" {
  value       = aws_instance.bastion.id
  description = "Connect: aws ssm start-session --target <id>"
}

output "rds_security_group_id" {
  value       = aws_security_group.rds.id
  description = "RDS security group — use when adding RDS to this VPC"
}

output "ssm_connect_command" {
  value       = "aws ssm start-session --target ${aws_instance.bastion.id} --region ${var.aws_region}"
  description = "Run this to connect to bastion host"
}

output "guardduty_detector_id" {
  value       = aws_guardduty_detector.main.id
  description = "GuardDuty detector ID"
}

output "sns_topic_arn" {
  value       = aws_sns_topic.alerts.arn
  description = "SNS alerts topic ARN"
}
