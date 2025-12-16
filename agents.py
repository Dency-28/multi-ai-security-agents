import boto3
from datetime import datetime, timezone

# -----------------------------
# USER / IAM SECURITY AGENT
# -----------------------------
def user_security_agent(inactive_days=90):
    iam = boto3.client("iam", verify=False)
    users = iam.list_users()["Users"]

    inactive_users = []
    now = datetime.now(timezone.utc)

    for user in users:
        username = user["UserName"]

        # Check console login
        try:
            login_profile = iam.get_login_profile(UserName=username)
            password_used = iam.get_user(UserName=username)["User"].get("PasswordLastUsed")
        except iam.exceptions.NoSuchEntityException:
            password_used = None

        # Check access key usage
        keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        key_used_recently = False

        for key in keys:
            usage = iam.get_access_key_last_used(
                AccessKeyId=key["AccessKeyId"]
            )
            last_used = usage["AccessKeyLastUsed"].get("LastUsedDate")
            if last_used:
                if (now - last_used).days <= inactive_days:
                    key_used_recently = True

        # Final decision
        if not password_used and not key_used_recently:
            inactive_users.append(username)

    return {
        "agent": "User Security Agent",
        "inactive_users": inactive_users,
        "checked_on": str(now)
    }

# -----------------------------
# NETWORK SECURITY AGENT (AWS)
# -----------------------------
def network_security_agent():
    ec2 = boto3.client("ec2", verify=False)
    open_ports = []

    security_groups = ec2.describe_security_groups()["SecurityGroups"]

    for sg in security_groups:
        for rule in sg.get("IpPermissions", []):
            for ip in rule.get("IpRanges", []):
                if ip.get("CidrIp") == "0.0.0.0/0":
                    open_ports.append({
                        "SecurityGroup": sg["GroupName"],
                        "Port": rule.get("FromPort"),
                        "Protocol": rule.get("IpProtocol")
                    })

    return {
        "agent": "Network Security Agent",
        "open_ports": open_ports
    }

# -----------------------------
# CODE SECURITY AGENT (LIGHTWEIGHT)
# -----------------------------
def code_security_agent():
    """
    Simulated dependency scan.
    Returns issues ONLY if vulnerabilities exist.
    """

    # Toggle this for demo
    vulnerable = False  # change to True to simulate issues

    if vulnerable:
        issues = [
            {"package": "log4j", "issue": "Critical vulnerability"},
            {"package": "spring-core", "issue": "Deprecated version"}
        ]
    else:
        issues = []

    return {
        "agent": "Code Security Agent",
        "dependency_issues": issues
    }
