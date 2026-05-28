"""
GuardDuty Risk Scorer — Lambda Function
========================================
Implements the weighted risk framework from:
"Novice-Induced AWS Misconfigurations: Organisational Risks for SMEs
and a GuardDuty-Integrated Weighted Risk Framework"
Author: Lilian Okigweh | github.com/Lilian-cloudtech

Triggered by EventBridge when GuardDuty emits MEDIUM or HIGH findings.
Calculates a weighted risk score and publishes a structured alert to SNS.
"""

import json
import os
import boto3
import logging
from datetime import datetime

logger = logging.getLogger()
logger.setLevel(logging.INFO)

sns = boto3.client("sns")
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

# ─── Risk Weights ──────────────────────────────────────────────────────────
# Severity multiplier (maps GuardDuty 0-10 float to risk band)
SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH":     8,
    "MEDIUM":   5,
    "LOW":      1,
}

# Category weights — how dangerous is this class of finding for an SME?
CATEGORY_WEIGHTS = {
    "Backdoor":          9,
    "Behavior":          6,
    "CryptoCurrency":    5,
    "DefenseEvasion":    8,
    "Discovery":         4,
    "Exfiltration":      9,
    "Impact":            9,
    "InitialAccess":     7,
    "PenTest":           3,
    "Persistence":       8,
    "Policy":            6,
    "PrivilegeEscalation": 9,
    "Recon":             5,
    "Stealth":           8,
    "Trojan":            9,
    "UnauthorizedAccess": 8,
}

# Resource type weights — higher = more critical asset for SMEs
RESOURCE_WEIGHTS = {
    "AccessKey":       9,  # Credential compromise
    "Instance":        7,  # Compute takeover
    "S3Bucket":        8,  # Data exposure
    "RDSDBInstance":   8,  # Database breach
    "IAMUser":         9,  # Identity compromise
    "Lambda":          6,
    "EKSCluster":      7,
    "Container":       6,
}

DEFAULT_CATEGORY_WEIGHT = 5
DEFAULT_RESOURCE_WEIGHT = 5


def get_severity_band(severity_float: float) -> str:
    if severity_float >= 9.0:
        return "CRITICAL"
    elif severity_float >= 7.0:
        return "HIGH"
    elif severity_float >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"


def extract_finding_category(finding_type: str) -> str:
    """GuardDuty finding types follow pattern: Category:ResourceType/ThreatName"""
    if ":" in finding_type:
        return finding_type.split(":")[0]
    return "Unknown"


def extract_resource_type(detail: dict) -> str:
    resource = detail.get("resource", {})
    return resource.get("resourceType", "Unknown")


def calculate_risk_score(severity_band: str, category: str, resource_type: str) -> dict:
    """
    Weighted risk score formula:
    score = (severity_weight * 0.5) + (category_weight * 0.3) + (resource_weight * 0.2)
    Normalised to 10.
    """
    s = SEVERITY_WEIGHTS.get(severity_band, 5)
    c = CATEGORY_WEIGHTS.get(category, DEFAULT_CATEGORY_WEIGHT)
    r = RESOURCE_WEIGHTS.get(resource_type, DEFAULT_RESOURCE_WEIGHT)

    weighted = (s * 0.5) + (c * 0.3) + (r * 0.2)

    return {
        "score": round(weighted, 2),
        "severity_component": s,
        "category_component": c,
        "resource_component": r,
        "risk_band": "CRITICAL" if weighted >= 8 else "HIGH" if weighted >= 6 else "MEDIUM" if weighted >= 4 else "LOW"
    }


def format_alert_message(finding: dict, risk: dict) -> str:
    detail = finding.get("detail", {})
    return f"""
🚨 AWS SECURITY ALERT — GuardDuty Finding
==========================================
Time:          {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
Account:       {finding.get('account', 'Unknown')}
Region:        {finding.get('region', 'Unknown')}

Finding:       {detail.get('type', 'Unknown')}
Title:         {detail.get('title', 'Unknown')}
Description:   {detail.get('description', 'N/A')}

Severity:      {detail.get('severity', 'Unknown')} / 10
Resource:      {detail.get('resource', {}).get('resourceType', 'Unknown')}

─── Weighted Risk Score (Dissertation Framework) ───
Score:         {risk['score']} / 10
Risk Band:     {risk['risk_band']}
Components:    Severity={risk['severity_component']} (×0.5)
               Category={risk['category_component']} (×0.3)
               Resource={risk['resource_component']} (×0.2)

─── Recommended Actions ────────────────────────────
{'• Immediate investigation required — isolate affected resource' if risk['risk_band'] in ['CRITICAL', 'HIGH'] else '• Review finding in GuardDuty console and assess context'}
• Check CloudTrail logs for associated API calls
• Review IAM permissions for affected identity
• Document findings per incident response procedure

GuardDuty Console: https://console.aws.amazon.com/guardduty/
Finding ID: {detail.get('id', 'N/A')}
==========================================
"""


def lambda_handler(event, context):
    logger.info("Received GuardDuty finding: %s", json.dumps(event))

    try:
        detail = event.get("detail", {})
        severity_float = float(detail.get("severity", 0))
        finding_type = detail.get("type", "Unknown:Unknown")

        severity_band = get_severity_band(severity_float)
        category = extract_finding_category(finding_type)
        resource_type = extract_resource_type(detail)

        risk = calculate_risk_score(severity_band, category, resource_type)

        logger.info("Risk score calculated: %s", risk)

        message = format_alert_message(event, risk)
        subject = f"[{risk['risk_band']}] GuardDuty: {finding_type} | Score {risk['score']}/10"

        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )

        logger.info("Alert published to SNS successfully")

        return {
            "statusCode": 200,
            "finding_type": finding_type,
            "risk_score": risk["score"],
            "risk_band": risk["risk_band"],
        }

    except Exception as e:
        logger.error("Error processing finding: %s", str(e))
        raise
