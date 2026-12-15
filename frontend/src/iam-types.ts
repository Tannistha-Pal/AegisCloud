export type PermissionGrant = {
  action: string;
  resource: string;
  condition?: Record<string, unknown>;
};
export type DriftComparison = {
  added_permissions: PermissionGrant[];
  removed_permissions: PermissionGrant[];
  added_denials: PermissionGrant[];
  removed_denials: PermissionGrant[];
  scope_expansions: { from: PermissionGrant; to: PermissionGrant }[];
  scope_reductions: { from: PermissionGrant; to: PermissionGrant }[];
  condition_changes: { action: string; resource: string; from?: unknown; to?: unknown }[];
  risk_score: number;
  risk_level: string;
  triggered_rules: string[];
  risk_reason: string;
  potential_security_impact: string;
  recommended_remediation: string;
  reasons: DriftReason[];
};
export type PolicySnapshot = {
  id: string;
  identity_id: string;
  label: string;
  created_at: string;
  policy_document: Record<string, unknown>;
  grants: PermissionGrant[];
  denials: PermissionGrant[];
  warnings: string[];
  document_hash: string;
};
export type PolicyBaseline = {
  id: string;
  identity_id: string;
  snapshot_id: string;
  created_at: string;
  note: string;
  grant_count: number;
};
export type IAMIdentity = {
  id: string;
  name: string;
  identity_type: string;
  provider: string;
  account_id: string;
  arn: string;
  environment: string;
  owner: string;
  description?: string;
  source?: string;
  snapshot_count: number;
  latest_snapshot: PolicySnapshot | null;
  baseline: PolicyBaseline | null;
  baseline_snapshot?: PolicySnapshot | null;
  baseline_comparison?: DriftComparison | null;
  snapshots?: PolicySnapshot[];
};
export type DriftReason = {
  rule_id: string;
  title: string;
  points: number;
  explanation: string;
};
export type DriftFinding = {
  id: string;
  identity_id: string;
  identity_name: string;
  baseline_id: string;
  snapshot_id: string;
  baseline_at: string | null;
  snapshot_at: string | null;
  created_at: string;
  updated_at: string;
  status: "open" | "approved" | "dismissed" | "resolved";
  added_permissions: PermissionGrant[];
  removed_permissions: PermissionGrant[];
  added_denials: PermissionGrant[];
  removed_denials: PermissionGrant[];
  risk_score: number;
  risk_level: string;
  triggered_rules: string[];
  risk_reason: string;
  potential_security_impact: string;
  recommended_remediation: string;
  reasons: DriftReason[];
};
export type IAMDashboard = {
  identity_count: number;
  baselined_identity_count: number;
  baseline_coverage_percent: number;
  total_findings: number;
  open_findings: number;
  pending_reviews: number;
  high_risk_findings: number;
  added_permission_count: number;
  last_finding_at: string | null;
  risk_distribution: Record<"low" | "medium" | "high" | "critical", number>;
  recent_identity_changes: {
    snapshot_id: string; identity_id: string; identity_name: string; provider: string;
    label: string; changed_at: string; grant_count: number; denial_count: number;
  }[];
  mode: string;
  aws_collection: string;
};
export type IAMPage<T> = { items: T[]; total: number; page: number; size: number };
export type DemoScenario = {
  id: string;
  name: string;
  description: string;
  identity: { name: string; identity_type: string; environment: string; owner: string };
  baseline_policy: Record<string, unknown>;
  modified_policy: Record<string, unknown>;
  expected: {
    added_permissions: PermissionGrant[];
    removed_permissions: PermissionGrant[];
    added_denials: PermissionGrant[];
    removed_denials: PermissionGrant[];
    risk_score: number;
    risk_level: string;
    triggered_rules: string[];
    explanation: string;
  };
};

export type AWSStatus = {
  status: "not_configured" | "not_tested" | "connected" | "missing_credentials" | "error";
  region: string;
  credential_source: string;
  account_id: string | null;
  last_successful_connection_at: string | null;
  last_collection_at: string | null;
  last_error: string | null;
  profile_name: string | null;
  secret_keys_stored: boolean;
};

export type AWSCollection = {
  id: string;
  source: "aws-collected" | "mocked" | "synthetic";
  status: "running" | "complete" | "success" | "partial" | "failed";
  account_id: string | null;
  region: string;
  started_at: string;
  finished_at: string | null;
  identities_discovered: number;
  policies_collected: number;
  failure_count: number;
  errors: unknown[];
  policy_versions_collected: number;
};

export type AWSPolicyVersion = {
  id: string;
  role_arn: string;
  policy_name: string;
  policy_arn: string;
  version_id: string;
  is_default: boolean;
  create_date: string | null;
  document: Record<string, unknown>;
  document_hash: string;
  collected_at: string;
};

export type AWSRole = {
  name: string;
  arn: string | null;
  role_id: string | null;
  path: string | null;
  create_date: string | null;
  description: string | null;
  max_session_duration: number | null;
  permissions_boundary: unknown | null;
  tags: unknown[];
};

export type TrustPrincipal = {
  value: string;
  kind: "wildcard" | "aws-account" | "aws-principal" | "service" | "federated" | "canonical-user" | "other";
};

export type TrustDriftFinding = {
  id: string;
  identity_id: string;
  identity_name: string;
  identity_arn: string;
  baseline_id: string;
  snapshot_id: string;
  created_at: string;
  updated_at: string;
  status: "open" | "reviewed" | "accepted" | "resolved" | "dismissed";
  drift_category: string;
  previous_value: Record<string, unknown>;
  current_value: Record<string, unknown>;
  added_principals: TrustPrincipal[];
  removed_principals: TrustPrincipal[];
  triggered_rules: string[];
  risk_score: number;
  risk_level: "low" | "medium" | "high" | "critical";
  explanation: string;
  potential_security_impact: string;
  recommended_remediation: string;
  source: "synthetic" | "mocked" | "aws-collected" | "operator-supplied";
  related_cloudtrail: {
    event_id: string;
    event_name: string;
    event_time: string | null;
    actor_arn: string | null;
    source_ip: string | null;
    match_type: string;
    confidence: string;
    explanation: string;
    validation_status: "complete" | "incomplete";
    missing_fields: string[];
    warnings: string[];
  }[];
};

export type TrustComparison = {
  identity_id: string;
  identity_name: string;
  baseline_required: boolean;
  previous: {
    snapshot_id: string; trust_policy: Record<string, unknown>; source: string; warnings?: string[];
  } | null;
  current: {
    snapshot_id: string; trust_policy: Record<string, unknown>; source: string; warnings?: string[];
  } | null;
  comparison: {
    drift_category: string;
    added_principals: TrustPrincipal[];
    removed_principals: TrustPrincipal[];
    triggered_rules: string[];
    risk_score: number;
    risk_level: "low" | "medium" | "high" | "critical";
    explanation: string;
    potential_security_impact: string;
    recommended_remediation: string;
    warnings?: string[];
    unsupported_constructs_changed?: boolean;
  } | null;
};

export type CloudTrailEvent = {
  id: string;
  event_id: string | null;
  event_name: string;
  event_time: string;
  actor_arn: string | null;
  actor_type: string | null;
  aws_account_id: string | null;
  target_resource: string | null;
  source_ip: string | null;
  request_parameters: Record<string, unknown>;
  policy_information: Record<string, unknown>;
  source: "CLOUDTRAIL-UPLOAD";
  imported_at: string;
  validation_status: "complete" | "incomplete";
  missing_fields: string[];
  warnings: string[];
};
