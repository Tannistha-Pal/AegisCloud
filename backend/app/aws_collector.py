"""Read-only AWS IAM collection using the standard boto3 credential provider chain."""

import json
import urllib.parse
from typing import Any


class AWSCollectionError(RuntimeError):
    pass


def _safe_error(exc: Exception) -> str:
    if hasattr(exc, "response"):
        response = exc.response or {}
        error = response.get("Error") or {}
        code = error.get("Code")
        message = error.get("Message")
        if code or message:
            return f"{code or 'AWSError'}: {message or str(exc)}"
    return f"{type(exc).__name__}: {str(exc)}"


def _decode_policy(document: Any) -> dict:
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        if "%" in document:
            document = urllib.parse.unquote(document)
        decoded = json.loads(document)
        if not isinstance(decoded, dict):
            raise AWSCollectionError("AWS returned a policy document that is not a JSON object")
        return decoded
    raise AWSCollectionError("AWS returned an unsupported policy document")


def create_session(region: str | None = None, profile_name: str | None = None):
    try:
        import boto3
    except ImportError as exc:
        raise AWSCollectionError("Boto3 is not installed") from exc
    if profile_name:
        return boto3.Session(profile_name=profile_name, region_name=region)
    return boto3.Session(region_name=region)


def validate_connection(region: str | None = None, profile_name: str | None = None) -> dict:
    try:
        session = create_session(region=region, profile_name=profile_name)
        identity = session.client("sts", region_name=region).get_caller_identity()
        return {
            "status": "connected",
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "region": region or session.region_name or "us-east-1",
            "credential_source": "aws-profile" if profile_name else "provider-chain",
        }
    except Exception as exc:
        if type(exc).__name__ in {"NoCredentialsError", "PartialCredentialsError"}:
            return {
                "status": "missing_credentials",
                "account_id": None,
                "arn": None,
                "region": region or "us-east-1",
                "credential_source": "provider-chain",
                "error": "AWS credentials were not available from the standard credential provider chain.",
            }
        return {
            "status": "error",
            "account_id": None,
            "arn": None,
            "region": region or "us-east-1",
            "credential_source": "aws-profile" if profile_name else "provider-chain",
            "error": _safe_error(exc),
        }


class AWSIAMCollector:
    """Collect role configuration through read-only IAM and STS operations."""

    def __init__(self, region: str = "us-east-1", profile_name: str | None = None, client=None, account_id: str | None = None):
        self.region = region
        self.profile_name = profile_name
        if client is not None:
            self.iam = client
            self.account_id = account_id
        else:
            session = create_session(region=region, profile_name=profile_name)
            self.iam = session.client("iam", region_name=region)
            identity = session.client("sts", region_name=region).get_caller_identity()
            self.account_id = identity.get("Account")

    def collect(self, role_name: str | None = None) -> dict:
        roles = []
        errors = []

        try:
            if role_name:
                role_response = self.iam.get_role(RoleName=role_name)
                role_summaries = [role_response["Role"]]
            else:
                paginator = self.iam.get_paginator("list_roles")
                role_summaries = []
                for page in paginator.paginate():
                    role_summaries.extend(page.get("Roles", []))

            for summary in role_summaries:
                name = summary["RoleName"]
                try:
                    role = self._collect_role(summary)
                    roles.append(role)
                except Exception as exc:
                    errors.append({"role_name": name, "error": _safe_error(exc)})
        except Exception as exc:
            raise AWSCollectionError(_safe_error(exc)) from exc

        return {
            "account_id": self.account_id,
            "region": self.region,
            "source": "aws-collected",
            "roles": roles,
            "identities_discovered": len(role_summaries) if "role_summaries" in locals() else len(roles),
            "policies_collected": sum(
                len(role["attached_managed_policies"]) + len(role["inline_policies"]) for role in roles
            ),
            "failure_count": len(errors),
            "errors": errors,
        }

    def _collect_role(self, summary: dict) -> dict:
        role_name = summary["RoleName"]
        arn = summary["Arn"]

        attached = []
        attached_paginator = self.iam.get_paginator("list_attached_role_policies")
        for page in attached_paginator.paginate(RoleName=role_name):
            attached.extend(page.get("AttachedPolicies", []))

        attached_policies = []
        for policy in attached:
            policy_arn = policy["PolicyArn"]
            policy_details = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]
            default_version_id = policy_details["DefaultVersionId"]
            version = self.iam.get_policy_version(
                PolicyArn=policy_arn, VersionId=default_version_id
            )["PolicyVersion"]
            attached_policies.append({
                "name": policy["PolicyName"],
                "arn": policy_arn,
                "default_version_id": default_version_id,
                "document": _decode_policy(version["Document"]),
            })

        inline_names = []
        inline_paginator = self.iam.get_paginator("list_role_policies")
        for page in inline_paginator.paginate(RoleName=role_name):
            inline_names.extend(page.get("PolicyNames", []))

        inline_policies = []
        for policy_name in inline_names:
            response = self.iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
            inline_policies.append({
                "name": policy_name,
                "document": _decode_policy(response["PolicyDocument"]),
            })

        trust_policy = _decode_policy(summary["AssumeRolePolicyDocument"])
        return {
            "name": role_name,
            "arn": arn,
            "role_id": summary.get("RoleId"),
            "path": summary.get("Path"),
            "create_date": summary.get("CreateDate").isoformat() if hasattr(summary.get("CreateDate"), "isoformat") else None,
            "description": summary.get("Description"),
            "max_session_duration": summary.get("MaxSessionDuration"),
            "permissions_boundary": summary.get("PermissionsBoundary"),
            "tags": summary.get("Tags", []),
            "attached_managed_policies": attached_policies,
            "inline_policies": inline_policies,
            "trust_policy": trust_policy,
        }
