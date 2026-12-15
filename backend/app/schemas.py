import json
import math
import re
from datetime import datetime, timezone
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex}", max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    timestamp: datetime
    source_type: Literal["network", "endpoint", "auth", "system"]
    host_id: str | None = Field(default=None, max_length=200)
    user_id: str | None = Field(default=None, max_length=200)
    src_ip: str | None = Field(default=None, max_length=100)
    dst_ip: str | None = Field(default=None, max_length=100)
    protocol: str | None = Field(default=None, max_length=30)
    event_name: str = Field(min_length=1, max_length=200)
    features: dict[str, float | int | str | bool | None] = Field(default_factory=dict, max_length=150)
    labels: dict[str, str] = Field(default_factory=dict, max_length=10)
    raw_ref: str | None = Field(default=None, max_length=300)

    @field_validator("timestamp")
    @classmethod
    def aware_timestamp(cls, value):
        if value.tzinfo is None:
            raise ValueError("timestamp must include a UTC offset or Z")
        return value.astimezone(timezone.utc)

    @field_validator("features", "labels")
    @classmethod
    def safe_fields(cls, value):
        if len(json.dumps(value)) > 16000:
            raise ValueError("features/labels exceed 16 KB")
        for key, item in value.items():
            if len(key) > 100 or re.search(r"password|secret|token|payload|command_line", key, re.I):
                raise ValueError("sensitive/raw fields are not retained; use sanitized metadata")
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError("nonfinite numeric values are not accepted")
            if item is None:
                continue
            if key in {"asset_criticality", "bytes_out", "flow_duration", "unique_ports", "failed_attempts"}:
                try:
                    number = float(item)
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{key} must be a finite number") from exc
                if not math.isfinite(number) or number < 0:
                    raise ValueError(f"{key} must be a finite nonnegative number")
                if key == "asset_criticality" and number > 1:
                    raise ValueError("asset_criticality must be between 0 and 1")
            if key == "suspicious_process" and not isinstance(item, bool):
                raise ValueError("suspicious_process must be a boolean")
        return value


class IngestRequest(BaseModel):
    events: Annotated[list[EventIn], Field(min_length=1, max_length=1000)]


class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "acknowledged", "investigating", "closed"] | None = None
    assignee: str | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, min_length=1, max_length=2000)


class ResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: str = Field(max_length=60)
    action: Literal["isolate_host", "block_source", "disable_account"] = "isolate_host"
    approved: bool = False
    confirmation: str = Field(default="", max_length=100)
    adapter: Literal["simulation"] = "simulation"


class SettingsPatch(BaseModel):
    retention_days: int = Field(ge=1, le=365)


class RiskConfig(BaseModel):
    detector_weight: float = Field(default=0.75, ge=0, le=1)
    asset_weight: float = Field(default=0.15, ge=0, le=1)
    correlation_weight: float = Field(default=0.10, ge=0, le=1)

    @model_validator(mode="after")
    def unit_sum(self):
        if abs(self.detector_weight + self.asset_weight + self.correlation_weight - 1) > 1e-6:
            raise ValueError("risk weights must sum to 1")
        return self


class PolicySnapshotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_document: dict[str, Any]
    label: str = Field(default="Policy snapshot", min_length=1, max_length=160)


class IdentityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=200)
    identity_type: Literal["user", "role", "workload", "service_account"]
    environment: str = Field(default="local", min_length=1, max_length=80)
    owner: str = Field(default="", max_length=120)


class BaselineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=500)


class DriftFindingPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "approved", "dismissed", "resolved"]


class DemoResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal["RESET_DEMO_SCENARIOS"]


class AWSConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    region: str = Field(
        default="us-east-1",
        min_length=1,
        max_length=80,
        pattern=r"^[a-z0-9-]+$",
    )
    profile_name: str | None = Field(default=None, max_length=200)


class AWSCollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    role_name: str | None = Field(default=None, min_length=1, max_length=200)


class TrustSnapshotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trust_policy: dict[str, Any]
    source: Literal["synthetic", "mocked", "aws-collected", "operator-supplied"] = "synthetic"
    label: str = Field(default="Trust policy snapshot", min_length=1, max_length=160)


class TrustBaselineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=500)


class TrustFindingPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "reviewed", "accepted", "resolved", "dismissed"]
