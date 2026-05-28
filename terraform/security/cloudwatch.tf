# ─── SNS ALERTS ────────────────────────────────────────────────────────────
resource "aws_sns_topic" "alerts" {
  name = "security-alerts"
  tags = { Name = "security-alerts" }
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ─── CLOUDWATCH LOG GROUP ──────────────────────────────────────────────────
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/audit-logs"
  retention_in_days = 90
}

# ─── METRIC FILTERS ────────────────────────────────────────────────────────
resource "aws_cloudwatch_log_metric_filter" "root_usage" {
  name           = "RootAccountUsage"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
  metric_transformation { name = "RootAccountUsage"; namespace = "CloudTrailMetrics"; value = "1" }
}

resource "aws_cloudwatch_log_metric_filter" "unauthorised_api" {
  name           = "UnauthorisedAPICalls"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
  metric_transformation { name = "UnauthorisedAPICalls"; namespace = "CloudTrailMetrics"; value = "1" }
}

resource "aws_cloudwatch_log_metric_filter" "no_mfa_console" {
  name           = "ConsoleSignInWithoutMFA"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") }"
  metric_transformation { name = "ConsoleSignInWithoutMFA"; namespace = "CloudTrailMetrics"; value = "1" }
}

# ─── CLOUDWATCH ALARMS ─────────────────────────────────────────────────────
resource "aws_cloudwatch_metric_alarm" "root_usage" {
  alarm_name          = "root-account-usage"
  alarm_description   = "Root account used — should never happen"
  metric_name         = "RootAccountUsage"
  namespace           = "CloudTrailMetrics"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "unauthorised_api" {
  alarm_name          = "unauthorised-api-calls"
  alarm_description   = "Multiple unauthorised API calls detected"
  metric_name         = "UnauthorisedAPICalls"
  namespace           = "CloudTrailMetrics"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "no_mfa_console" {
  alarm_name          = "console-signin-no-mfa"
  alarm_description   = "Console login without MFA"
  metric_name         = "ConsoleSignInWithoutMFA"
  namespace           = "CloudTrailMetrics"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "billing" {
  alarm_name          = "monthly-billing-threshold"
  alarm_description   = "Monthly AWS spend exceeded threshold"
  metric_name         = "EstimatedCharges"
  namespace           = "AWS/Billing"
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.billing_alarm_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  dimensions          = { Currency = "USD" }
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}
