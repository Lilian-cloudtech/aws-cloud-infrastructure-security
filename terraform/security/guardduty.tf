# ─── GUARDDUTY ─────────────────────────────────────────────────────────────
resource "aws_guardduty_detector" "main" {
  enable = true
  datasources {
    s3_logs { enable = true }
    malware_protection { scan_ec2_instance_with_findings { ebs_volumes { enable = true } } }
  }
  tags = { Name = "guardduty-detector" }
}

# ─── EVENTBRIDGE — route HIGH/MEDIUM findings to Lambda ───────────────────
resource "aws_cloudwatch_event_rule" "guardduty" {
  name          = "guardduty-high-medium-findings"
  description   = "Route GuardDuty HIGH/MEDIUM findings to risk scorer Lambda"
  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail      = { severity = [{ numeric = [">=", 4] }] }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.guardduty.name
  arn  = aws_lambda_function.risk_scorer.arn
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.risk_scorer.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty.arn
}

# ─── LAMBDA RISK SCORER ────────────────────────────────────────────────────
data "archive_file" "risk_scorer" {
  type        = "zip"
  source_file = "${path.module}/../../lambda/risk_scorer.py"
  output_path = "${path.module}/../../lambda/risk_scorer.zip"
}

resource "aws_iam_role" "lambda" {
  name = "lambda-risk-scorer-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "lambda_sns" {
  name = "lambda-sns-publish"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn }]
  })
}

resource "aws_lambda_function" "risk_scorer" {
  filename         = data.archive_file.risk_scorer.output_path
  function_name    = "guardduty-risk-scorer"
  role             = aws_iam_role.lambda.arn
  handler          = "risk_scorer.lambda_handler"
  runtime          = "python3.12"
  source_code_hash = data.archive_file.risk_scorer.output_base64sha256
  timeout          = 30
  environment { variables = { SNS_TOPIC_ARN = aws_sns_topic.alerts.arn } }
  tags = { Name = "guardduty-risk-scorer" }
}

# ─── IAM ACCESS ANALYZER ───────────────────────────────────────────────────
resource "aws_accessanalyzer_analyzer" "main" {
  analyzer_name = "account-access-analyzer"
  type          = "ACCOUNT"
}
