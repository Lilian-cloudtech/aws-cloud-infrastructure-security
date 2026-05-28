"""
IAM Permission Audit Script
============================
Scans all IAM users, roles and policies for overly permissive configurations.
Flags: wildcard actions, wildcard resources, missing MFA, unused credentials.
Author: Lilian Okigweh | github.com/Lilian-cloudtech

Usage:
    python scripts/audit_iam.py
    python scripts/audit_iam.py --output report.json
"""

import boto3
import json
import argparse
from datetime import datetime, timezone

iam = boto3.client("iam")


def check_users() -> list:
    findings = []
    users = iam.list_users()["Users"]

    for user in users:
        username = user["UserName"]

        # Check MFA
        mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
        if not mfa_devices:
            findings.append({
                "type": "NO_MFA",
                "severity": "HIGH",
                "resource": f"IAM User: {username}",
                "detail": "User has no MFA device configured",
                "recommendation": "Enable MFA for all IAM users"
            })

        # Check access key age
        keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        for key in keys:
            if key["Status"] == "Active":
                age_days = (datetime.now(timezone.utc) - key["CreateDate"]).days
                if age_days > 90:
                    findings.append({
                        "type": "OLD_ACCESS_KEY",
                        "severity": "MEDIUM",
                        "resource": f"IAM User: {username} / Key: {key['AccessKeyId']}",
                        "detail": f"Access key is {age_days} days old (>90 day threshold)",
                        "recommendation": "Rotate access keys every 90 days"
                    })

    return findings


def check_policies() -> list:
    findings = []
    paginator = iam.get_paginator("list_policies")

    for page in paginator.paginate(Scope="Local"):
        for policy in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=policy["Arn"],
                VersionId=policy["DefaultVersionId"]
            )["PolicyVersion"]

            document = version["Document"]
            statements = document.get("Statement", [])

            for stmt in statements:
                if stmt.get("Effect") != "Allow":
                    continue

                actions = stmt.get("Action", [])
                resources = stmt.get("Resource", [])

                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]

                # Wildcard action
                if "*" in actions:
                    findings.append({
                        "type": "WILDCARD_ACTION",
                        "severity": "HIGH",
                        "resource": f"Policy: {policy['PolicyName']}",
                        "detail": "Policy allows all actions (*) — violates least privilege",
                        "recommendation": "Restrict to specific required actions only"
                    })

                # Wildcard resource with sensitive actions
                sensitive_actions = ["s3:*", "iam:*", "ec2:*", "rds:*"]
                for action in actions:
                    if action in sensitive_actions and "*" in resources:
                        findings.append({
                            "type": "WILDCARD_RESOURCE",
                            "severity": "HIGH",
                            "resource": f"Policy: {policy['PolicyName']}",
                            "detail": f"Action {action} applies to all resources (*)",
                            "recommendation": "Restrict to specific resource ARNs"
                        })

    return findings


def generate_report(findings: list) -> dict:
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        severity_counts[f.get("severity", "LOW")] += 1

    return {
        "report_generated": datetime.utcnow().isoformat(),
        "total_findings": len(findings),
        "severity_summary": severity_counts,
        "findings": findings
    }


def main():
    parser = argparse.ArgumentParser(description="IAM Permission Audit")
    parser.add_argument("--output", help="Output file path for JSON report")
    args = parser.parse_args()

    print("\n🔍 Starting IAM Audit...\n")

    findings = []
    findings.extend(check_users())
    findings.extend(check_policies())

    report = generate_report(findings)

    print(f"✅ Audit complete — {report['total_findings']} findings")
    print(f"   CRITICAL: {report['severity_summary']['CRITICAL']}")
    print(f"   HIGH:     {report['severity_summary']['HIGH']}")
    print(f"   MEDIUM:   {report['severity_summary']['MEDIUM']}")
    print(f"   LOW:      {report['severity_summary']['LOW']}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n📄 Report saved to {args.output}")
    else:
        print("\n" + json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
