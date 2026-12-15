"""Read-only AWS IAM collection using the standard boto3 credential provider chain."""

import json
import time
import urllib.parse
from typing import Any

from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)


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


def _retryable_error(exc: Exception) -> bool:
    if isinstance(exc, (
        ConnectionClosedError,
        ConnectTimeoutError,
        EndpointConnectionError,
        ReadTimeoutError,
    )):
        return True
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code") in {
            "InternalError",
            "RequestLimitExceeded",
            "ServiceUnavailable",
            "Throttling",
            "ThrottlingException",
        }
    return False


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

    def __init__(
        self,
        region: str = "us-east-1",
        profile_name: str | None = None,
        client=None,
        account_id: str | None = None,
        max_attempts: int = 3,
        retry_delay: float = 0.25,
    ):
        self.region = region
        self.profile_name = profile_name
        self.max_attempts = max_attempts
        self.retry_delay = retry_delay
        if client is not None:
            self.iam = client
            self.account_id = account_id
        else:
            session = create_session(region=region, profile_name=profile_name)
            client_config = Config(
                connect_timeout=5,
                read_timeout=10,
                retries={"max_attempts": 0},
            )
            self.iam = session.client("iam", region_name=region, config=client_config)
            identity = session.client("sts", region_name=region, config=client_config).get_caller_identity()
            self.account_id = identity.get("Account")

    def _call(self, operation, **kwargs):
        for attempt in range(1, self.max_attempts + 1):
            try:
                response = operation(**kwargs)
                if not isinstance(response, dict):
                    raise AWSCollectionError("AWS returned a malformed response")
                return response
            except AWSCollectionError:
                raise
            except Exception as exc:
                if attempt == self.max_attempts or not _retryable_error(exc):
                    raise AWSCollectionError(_safe_error(exc)) from exc
                time.sleep(self.retry_delay * (2 ** (attempt - 1)))

    def _paginate(self, operation, result_key, **kwargs):
        values = []
        marker = None
        while True:
            request = dict(kwargs)
            if marker:
                request["Marker"] = marker
            response = self._call(operation, **request)
            page_values = response.get(result_key, [])
            if not isinstance(page_values, list):
                raise AWSCollectionError(f"AWS returned malformed {result_key}")
            values.extend(page_values)
            if not response.get("IsTruncated"):
                return values
            marker = response.get("Marker")
            if not isinstance(marker, str) or not marker:
                raise AWSCollectionError("AWS returned an incomplete pagination response")

    @staticmethod
    def _role_metadata(summary):
        if not isinstance(summary, dict) or not isinstance(summary.get("RoleName"), str):
            raise AWSCollectionError("AWS returned malformed role metadata")
        create_date = summary.get("CreateDate")
        return {
            "name": summary["RoleName"],
            "arn": summary.get("Arn"),
            "role_id": summary.get("RoleId"),
            "path": summary.get("Path"),
            "create_date": create_date.isoformat() if hasattr(create_date, "isoformat") else None,
            "description": summary.get("Description"),
            "max_session_duration": summary.get("MaxSessionDuration"),
            "permissions_boundary": summary.get("PermissionsBoundary"),
            "tags": summary.get("Tags", []),
        }

    def list_roles(self) -> dict:
        try:
            summaries = self._paginate(self.iam.list_roles, "Roles")
            return {
                "account_id": self.account_id,
                "region": self.region,
                "roles": [self._role_metadata(summary) for summary in summaries],
            }
        except AWSCollectionError:
            raise
        except Exception as exc:
            raise AWSCollectionError(_safe_error(exc)) from exc

    def collect(self, role_name: str | None = None) -> dict:
        roles = []
        errors = []

        try:
            if role_name:
                role_response = self._call(self.iam.get_role, RoleName=role_name)
                role_summaries = [role_response["Role"]]
            else:
                role_summaries = self._paginate(self.iam.list_roles, "Roles")

            for summary in role_summaries:
                name = summary["RoleName"]
                try:
                    role, role_errors = self._collect_role(summary)
                    roles.append(role)
                    errors.extend(role_errors)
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
            "policy_versions_collected": sum(
                len(policy["versions"])
                for role in roles
                for policy in role["attached_managed_policies"]
            ),
            "failure_count": len(errors),
            "errors": errors,
        }

    def _collect_role(self, summary: dict) -> tuple[dict, list]:
        role_name = summary["RoleName"]
        arn = summary["Arn"]
        errors = []

        attached = []
        try:
            attached = self._paginate(
                self.iam.list_attached_role_policies,
                "AttachedPolicies",
                RoleName=role_name,
            )
        except AWSCollectionError as exc:
            errors.append({
                "role_name": role_name,
                "stage": "attached_policies",
                "error": str(exc),
            })

        attached_policies = []
        for policy in attached:
            policy_arn = policy["PolicyArn"]
            policy_name = policy.get("PolicyName") or policy_arn.rsplit("/", 1)[-1]
            try:
                policy_details = self._call(self.iam.get_policy, PolicyArn=policy_arn).get("Policy")
                if not isinstance(policy_details, dict):
                    raise AWSCollectionError("AWS returned malformed managed policy metadata")
                default_version_id = policy_details.get("DefaultVersionId")
                if not isinstance(default_version_id, str) or not default_version_id:
                    raise AWSCollectionError("AWS returned no default managed policy version")
                versions = []
                try:
                    version_summaries = self._paginate(
                        self.iam.list_policy_versions,
                        "Versions",
                        PolicyArn=policy_arn,
                    )
                except AWSCollectionError as exc:
                    errors.append({
                        "role_name": role_name,
                        "stage": "policy_versions",
                        "policy_arn": policy_arn,
                        "error": str(exc),
                    })
                    version_summaries = [{"VersionId": default_version_id, "IsDefaultVersion": True}]

                for version_summary in version_summaries:
                    version_id = version_summary.get("VersionId")
                    if not isinstance(version_id, str) or not version_id:
                        errors.append({
                            "role_name": role_name,
                            "stage": "policy_version",
                            "policy_arn": policy_arn,
                            "error": "AWS returned malformed policy version metadata",
                        })
                        continue
                    try:
                        version = self._call(
                            self.iam.get_policy_version,
                            PolicyArn=policy_arn,
                            VersionId=version_id,
                        ).get("PolicyVersion")
                        if not isinstance(version, dict):
                            raise AWSCollectionError("AWS returned malformed policy version")
                        versions.append({
                            "version_id": version_id,
                            "is_default": bool(version_summary.get("IsDefaultVersion"))
                            or version_id == default_version_id,
                            "create_date": (
                                version_summary.get("CreateDate").isoformat()
                                if hasattr(version_summary.get("CreateDate"), "isoformat")
                                else None
                            ),
                            "document": _decode_policy(version.get("Document")),
                        })
                    except (AWSCollectionError, KeyError, TypeError, ValueError) as exc:
                        errors.append({
                            "role_name": role_name,
                            "stage": "policy_version",
                            "policy_arn": policy_arn,
                            "version_id": version_id,
                            "error": str(exc),
                        })

                default_version = next(
                    (version for version in versions if version["is_default"]),
                    None,
                )
                if default_version is None:
                    errors.append({
                        "role_name": role_name,
                        "stage": "default_policy_version",
                        "policy_arn": policy_arn,
                        "error": "The default managed policy version could not be collected",
                    })
                attached_policies.append({
                    "name": policy_name,
                    "arn": policy_arn,
                    "default_version_id": default_version_id,
                    "document": default_version["document"] if default_version else {},
                    "versions": versions,
                })
            except (AWSCollectionError, KeyError, TypeError, ValueError) as exc:
                errors.append({
                    "role_name": role_name,
                    "stage": "managed_policy",
                    "policy_arn": policy_arn,
                    "error": str(exc),
                })

        inline_names = []
        try:
            inline_names = self._paginate(
                self.iam.list_role_policies,
                "PolicyNames",
                RoleName=role_name,
            )
        except AWSCollectionError as exc:
            errors.append({
                "role_name": role_name,
                "stage": "inline_policies",
                "error": str(exc),
            })

        inline_policies = []
        for policy_name in inline_names:
            try:
                response = self._call(
                    self.iam.get_role_policy,
                    RoleName=role_name,
                    PolicyName=policy_name,
                )
                inline_policies.append({
                    "name": policy_name,
                    "document": _decode_policy(response.get("PolicyDocument")),
                })
            except (AWSCollectionError, KeyError, TypeError, ValueError) as exc:
                errors.append({
                    "role_name": role_name,
                    "stage": "inline_policy",
                    "policy_name": policy_name,
                    "error": str(exc),
                })

        try:
            trust_policy = _decode_policy(summary.get("AssumeRolePolicyDocument"))
        except (AWSCollectionError, KeyError, TypeError, ValueError) as exc:
            trust_policy = None
            errors.append({
                "role_name": role_name,
                "stage": "trust_policy",
                "error": str(exc),
            })
        role = {
            "name": role_name,
            "arn": arn,
            "region": self.region,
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
            "_collection_errors": errors,
        }
        return role, errors
