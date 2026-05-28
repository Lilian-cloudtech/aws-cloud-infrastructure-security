# ─── SECURITY GROUPS ───────────────────────────────────────────────────────

resource "aws_security_group" "alb" {
  name        = "${var.environment}-alb-sg"
  description = "ALB — HTTP/HTTPS from internet"
  vpc_id      = aws_vpc.main.id
  ingress { from_port = 80;   to_port = 80;   protocol = "tcp"; cidr_blocks = ["0.0.0.0/0"]; description = "HTTP" }
  ingress { from_port = 443;  to_port = 443;  protocol = "tcp"; cidr_blocks = ["0.0.0.0/0"]; description = "HTTPS" }
  egress  { from_port = 0;    to_port = 0;    protocol = "-1";  cidr_blocks = ["0.0.0.0/0"] }
  tags = { Name = "${var.environment}-alb-sg" }
}

resource "aws_security_group" "app" {
  name        = "${var.environment}-app-sg"
  description = "App servers — traffic from ALB only"
  vpc_id      = aws_vpc.main.id
  ingress { from_port = 8080; to_port = 8080; protocol = "tcp"; security_groups = [aws_security_group.alb.id]; description = "From ALB only" }
  egress  { from_port = 0;    to_port = 0;    protocol = "-1";  cidr_blocks = ["0.0.0.0/0"] }
  tags = { Name = "${var.environment}-app-sg" }
}

resource "aws_security_group" "rds" {
  name        = "${var.environment}-rds-sg"
  description = "RDS — PostgreSQL from app servers only"
  vpc_id      = aws_vpc.main.id
  ingress { from_port = 5432; to_port = 5432; protocol = "tcp"; security_groups = [aws_security_group.app.id]; description = "PostgreSQL from app only" }
  egress  { from_port = 0;    to_port = 0;    protocol = "-1";  cidr_blocks = ["0.0.0.0/0"] }
  tags = { Name = "${var.environment}-rds-sg" }
}

resource "aws_security_group" "bastion" {
  name        = "${var.environment}-bastion-sg"
  description = "Bastion — no inbound SSH, SSM only"
  vpc_id      = aws_vpc.main.id
  egress { from_port = 0; to_port = 0; protocol = "-1"; cidr_blocks = ["0.0.0.0/0"] }
  tags = { Name = "${var.environment}-bastion-sg" }
}

# ─── NACLs ─────────────────────────────────────────────────────────────────

resource "aws_network_acl" "public" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.public[*].id
  ingress { rule_no = 100; protocol = "tcp"; action = "allow"; cidr_block = "0.0.0.0/0"; from_port = 80;   to_port = 80 }
  ingress { rule_no = 110; protocol = "tcp"; action = "allow"; cidr_block = "0.0.0.0/0"; from_port = 443;  to_port = 443 }
  ingress { rule_no = 120; protocol = "tcp"; action = "allow"; cidr_block = "0.0.0.0/0"; from_port = 1024; to_port = 65535 }
  egress  { rule_no = 100; protocol = "-1";  action = "allow"; cidr_block = "0.0.0.0/0"; from_port = 0;    to_port = 0 }
  tags = { Name = "${var.environment}-public-nacl" }
}

resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.private[*].id
  ingress { rule_no = 100; protocol = "tcp"; action = "allow"; cidr_block = var.vpc_cidr;  from_port = 0;    to_port = 65535 }
  ingress { rule_no = 110; protocol = "tcp"; action = "allow"; cidr_block = "0.0.0.0/0";  from_port = 1024; to_port = 65535 }
  egress  { rule_no = 100; protocol = "-1";  action = "allow"; cidr_block = "0.0.0.0/0";  from_port = 0;    to_port = 0 }
  tags = { Name = "${var.environment}-private-nacl" }
}
