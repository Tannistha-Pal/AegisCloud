import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { api, errorMessage } from "./api";
import type {
  AWSCollection, AWSPolicyVersion, AWSStatus, CloudTrailEvent, DemoScenario, DriftComparison, DriftFinding,
  AWSRole, IAMDashboard, IAMIdentity, IAMPage, PermissionGrant, PolicySnapshot, TrustComparison, TrustDriftFinding,
} from "./iam-types";

type Screen = "Overview" | "Identity inventory" | "Drift findings" | "AWS integration" | "Trust drift" | "CloudTrail" | "Demonstrations";
type ScenarioRun = {
  scenario: DemoScenario;
  identity: IAMIdentity;
  comparison: DriftComparison;
  finding: DriftFinding | null;
};
const screens: Screen[] = ["Overview", "Identity inventory", "Drift findings", "AWS integration", "Trust drift", "CloudTrail", "Demonstrations"];
const emptyDashboard: IAMDashboard = {
  identity_count: 0, baselined_identity_count: 0, baseline_coverage_percent: 0,
  total_findings: 0, open_findings: 0, pending_reviews: 0,
  high_risk_findings: 0, added_permission_count: 0, last_finding_at: null,
  risk_distribution: { low: 0, medium: 0, high: 0, critical: 0 },
  recent_identity_changes: [], mode: "synthetic-local", aws_collection: "pending",
};
const emptyAWSStatus: AWSStatus = {
  status: "not_configured", region: "us-east-1", credential_source: "provider-chain",
  account_id: null, last_successful_connection_at: null, last_collection_at: null,
  last_error: null, profile_name: null, secret_keys_stored: false,
};
const emptyPage = <T,>(): IAMPage<T> => ({ items: [], total: 0, page: 1, size: 50 });
const displayTime = (value: string | null) => value ? new Date(value).toLocaleString() : "—";
const permissionKey = (grant: PermissionGrant) =>
  `${grant.action} → ${grant.resource} / ${JSON.stringify(grant.condition ?? {})}`;
const permissionLabel = (grant: PermissionGrant) =>
  `${grant.action} → ${grant.resource}${grant.condition ? ` / Condition ${JSON.stringify(grant.condition)}` : ""}`;

function NavigationIcon({ screen }: { screen: Screen }) {
  const paths: Record<Screen, ReactNode> = {
    Overview: <><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></>,
    "Identity inventory": <><circle cx="9" cy="7" r="3" /><path d="M3 21v-2a6 6 0 0 1 12 0v2" /><path d="M16 11a4 4 0 0 1 5 4v6" /></>,
    "Drift findings": <><path d="M12 3 3 7v5c0 5 3.8 8.7 9 10 5.2-1.3 9-5 9-10V7l-9-4Z" /><path d="m8.5 12 2.2 2.2L15.8 9" /></>,
    "AWS integration": <><path d="M4 7h16v10H4z" /><path d="M8 11h8M8 15h5" /><path d="M7 3v4M17 3v4M7 17v4M17 17v4" /></>,
    "Trust drift": <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /><path d="M7 3 3 7M17 3l4 4" /></>,
    CloudTrail: <><path d="M4 5h16v14H4z" /><path d="M8 9h8M8 13h5M8 17h7" /></>,
    Demonstrations: <><path d="m8 5 11 7-11 7V5Z" /><path d="M4 5v14" /></>,
  };
  return <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[screen]}</svg>;
}

export default function App() {
  const [screen, setScreen] = useState<Screen>("Overview");
  const [dashboard, setDashboard] = useState(emptyDashboard);
  const [identities, setIdentities] = useState<IAMPage<IAMIdentity>>(emptyPage());
  const [findings, setFindings] = useState<IAMPage<DriftFinding>>(emptyPage());
  const [scenarios, setScenarios] = useState<DemoScenario[]>([]);
  const [scenarioRun, setScenarioRun] = useState<ScenarioRun | null>(null);
  const [awsStatus, setAWSStatus] = useState<AWSStatus>(emptyAWSStatus);
  const [awsCollections, setAWSCollections] = useState<IAMPage<AWSCollection>>(emptyPage());
  const [awsPolicyVersions, setAWSPolicyVersions] = useState<AWSPolicyVersion[]>([]);
  const [selectedAWSRun, setSelectedAWSRun] = useState("");
  const [awsRoles, setAWSRoles] = useState<AWSRole[]>([]);
  const [selectedAWSRole, setSelectedAWSRole] = useState("");
  const [trustFindings, setTrustFindings] = useState<IAMPage<TrustDriftFinding>>(emptyPage());
  const [trustComparison, setTrustComparison] = useState<TrustComparison | null>(null);
  const [cloudTrailEvents, setCloudTrailEvents] = useState<IAMPage<CloudTrailEvent>>(emptyPage());
  const [awsRegion, setAWSRegion] = useState("us-east-1");
  const [awsProfile, setAWSProfile] = useState("");
  const [cloudTrailFile, setCloudTrailFile] = useState<File | null>(null);
  const [resetConfirmation, setResetConfirmation] = useState("");
  const [selected, setSelected] = useState<IAMIdentity | null>(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [policyText, setPolicyText] = useState("");
  const [baselineNote, setBaselineNote] = useState("");
  const [trustPolicyText, setTrustPolicyText] = useState("{}");
  const [trustBaselineNote, setTrustBaselineNote] = useState("");
  const [newIdentityName, setNewIdentityName] = useState("");
  const [newIdentityType, setNewIdentityType] = useState("workload");
  const [newIdentityEnvironment, setNewIdentityEnvironment] = useState("development");
  const [newIdentityOwner, setNewIdentityOwner] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    let awsRoleError = "";
    try {
      const [summary, inventory, drift, demo] = await Promise.all([
        api<IAMDashboard>("/dashboard"),
        api<IAMPage<IAMIdentity>>(`/identities?page=1&size=100&q=${encodeURIComponent(search)}`),
        api<IAMPage<DriftFinding>>(`/findings?page=1&size=100${statusFilter ? `&status=${statusFilter}` : ""}`),
        api<{ items: DemoScenario[] }>("/demo/scenarios"),
      ]);
      setDashboard(summary);
      setIdentities(inventory);
      setFindings(drift);
      setScenarios(demo.items);
      const [statusValue, collectionsValue, trustValue, trailValue] = await Promise.all([
        api<AWSStatus>("/aws/status").catch(() => emptyAWSStatus),
        api<IAMPage<AWSCollection>>("/aws/collections?page=1&size=50").catch(() => emptyPage<AWSCollection>()),
        api<IAMPage<TrustDriftFinding>>("/trust/findings?page=1&size=100").catch(() => emptyPage<TrustDriftFinding>()),
        api<IAMPage<CloudTrailEvent>>("/cloudtrail/events?page=1&size=100").catch(() => emptyPage<CloudTrailEvent>()),
      ]);
      setAWSStatus(statusValue);
      setAWSRegion(statusValue.region);
      setAWSProfile(statusValue.profile_name || "");
      setAWSCollections(collectionsValue);
      if (statusValue.status === "connected") {
        const rolesValue = await api<{ roles: AWSRole[] }>("/aws/roles").catch(reason => {
          awsRoleError = `AWS role enumeration failed. ${errorMessage(reason)}`;
          return { roles: [] };
        });
        setAWSRoles(rolesValue.roles);
      } else {
        setAWSRoles([]);
      }
      setTrustFindings(trustValue);
      setCloudTrailEvents(trailValue);
      if (selected) {
        const fresh = inventory.items.find(item => item.id === selected.id);
        if (fresh) {
          const detail = await api<IAMIdentity>(`/identities/${encodeURIComponent(selected.id)}`);
          setSelected(detail);
          const comparison = await api<TrustComparison>(
            `/trust/identities/${encodeURIComponent(selected.id)}/comparison`,
          ).catch(() => null);
          setTrustComparison(comparison);
        }
      }
      setError(awsRoleError);
    } catch (reason) {
      setError(`Local API unavailable. ${errorMessage(reason)}`);
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, selected?.id]);

  useEffect(() => {
    setLoading(true);
    const timer = window.setTimeout(() => { void load(); }, 120);
    return () => window.clearTimeout(timer);
  }, [load]);

  async function perform(task: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try { await task(); } catch (reason) { setError(errorMessage(reason)); }
    finally { setBusy(false); }
  }

  async function runScenario(scenario: DemoScenario) {
    await perform(async () => {
      const result = await api<ScenarioRun>(`/demo/scenarios/${encodeURIComponent(scenario.id)}/run`, { method: "POST" });
      setScenarioRun(result);
      setNotice(result.finding
        ? `${scenario.name} produced ${result.finding.risk_level} risk drift (${result.finding.risk_score}/100).`
        : `${scenario.name}: no permission drift detected.`);
      await load();
    });
  }

  async function resetScenarios() {
    if (resetConfirmation !== "RESET DEMO") {
      setError('Type "RESET DEMO" to confirm removing scenario-generated records.');
      return;
    }
    await perform(async () => {
      const result = await api<{ identities_removed: number; snapshots_removed: number; findings_removed: number; audit_history_preserved: boolean }>("/demo/reset", {
        method: "POST", body: JSON.stringify({ confirm: "RESET_DEMO_SCENARIOS" }),
      });
      setScenarioRun(null);
      setSelected(null);
      setResetConfirmation("");
      setNotice(`Reset removed ${result.identities_removed} demo identities, ${result.snapshots_removed} snapshots, and ${result.findings_removed} findings. Audit history and non-demo records were preserved.`);
      await load();
    });
  }

  async function refresh() {
    setLoading(true);
    await load();
  }

  async function seedSynthetic() {
    await perform(async () => {
      const result = await api<{ created_identities: number; created_snapshots: number; external_calls: boolean }>("/identities/seed", { method: "POST" });
      setNotice(`Synthetic local data ready: ${result.created_identities} identities and ${result.created_snapshots} starting policies added. No external calls were made.`);
      await load();
    });
  }

  async function registerIdentity() {
    await perform(async () => {
      const identity = await api<IAMIdentity>("/identities", {
        method: "POST",
        body: JSON.stringify({
          name: newIdentityName, identity_type: newIdentityType,
          environment: newIdentityEnvironment, owner: newIdentityOwner,
        }),
      });
      setBaselineNote("");
      setNewIdentityName("");
      setNewIdentityOwner("");
      setNotice("Local identity registered. Add a valid policy snapshot, then capture its baseline.");
      await load();
      setSelected(identity);
      setPolicyText("{}");
    });
  }

  async function openIdentity(identity: IAMIdentity) {
    await perform(async () => {
      const detail = await api<IAMIdentity>(`/identities/${encodeURIComponent(identity.id)}`);
      const comparison = await api<TrustComparison>(
        `/trust/identities/${encodeURIComponent(identity.id)}/comparison`,
      ).catch(() => null);
      setSelected(detail);
      setTrustComparison(comparison);
      setTrustPolicyText(JSON.stringify(comparison?.current?.trust_policy ?? {}, null, 2));
      setTrustBaselineNote("");
      setPolicyText(JSON.stringify(detail.latest_snapshot?.policy_document ?? {}, null, 2));
      setBaselineNote("");
      setScreen("Identity inventory");
    });
  }

  async function captureBaseline() {
    if (!selected) return;
    await perform(async () => {
      const result = await api<{ message: string }>(`/identities/${encodeURIComponent(selected.id)}/baseline`, {
        method: "POST", body: JSON.stringify({ note: baselineNote }),
      });
      setNotice(result.message);
      setBaselineNote("");
      await load();
    });
  }

  async function captureTrustBaseline() {
    if (!selected) return;
    await perform(async () => {
      const result = await api<{ message: string }>(
        `/trust/identities/${encodeURIComponent(selected.id)}/baseline`,
        { method: "POST", body: JSON.stringify({ note: trustBaselineNote }) },
      );
      setTrustBaselineNote("");
      setNotice(`${result.message} No AWS trust policy was changed.`);
      await load();
    });
  }

  async function submitTrustSnapshot() {
    if (!selected) return;
    let document: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(trustPolicyText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setError("Trust policy must be a JSON object.");
        return;
      }
      document = parsed as Record<string, unknown>;
    } catch {
      setError("Trust policy editor contains invalid JSON. Correct it before saving.");
      return;
    }
    await perform(async () => {
      const result = await api<{
        snapshot: { trust_policy: Record<string, unknown>; warnings: string[] };
        baseline_required: boolean;
        finding: TrustDriftFinding | null;
      }>(`/trust/identities/${encodeURIComponent(selected.id)}/snapshots`, {
        method: "POST",
        body: JSON.stringify({
          trust_policy: document,
          source: "operator-supplied",
          label: "Operator-supplied trust policy",
        }),
      });
      setTrustPolicyText(JSON.stringify(result.snapshot.trust_policy, null, 2));
      setNotice(
        `Operator-supplied trust snapshot saved.${result.finding ? ` Trust finding ${result.finding.id} created.` : ""}` +
        (result.baseline_required ? " Capture a trust baseline to begin comparison." : " No AWS trust policy was changed."),
      );
      await load();
    });
  }

  async function submitSnapshot(documentOverride?: Record<string, unknown>, label = "Policy snapshot") {
    if (!selected) return;
    let document: Record<string, unknown>;
    try {
      document = documentOverride ?? JSON.parse(policyText) as Record<string, unknown>;
    } catch {
      setError("Policy editor contains invalid JSON. Correct it before saving.");
      return;
    }
    await perform(async () => {
      const result = await api<{
        baseline_required: boolean;
        snapshot: PolicySnapshot;
        comparison: { added_permissions: PermissionGrant[]; removed_permissions: PermissionGrant[] } | null;
        finding: DriftFinding | null;
        message: string;
      }>(`/identities/${encodeURIComponent(selected.id)}/snapshots`, {
        method: "POST", body: JSON.stringify({ label, policy_document: document }),
      });
      setPolicyText(JSON.stringify(result.snapshot.policy_document, null, 2));
      setNotice(result.message + (result.finding ? ` Finding ${result.finding.id} created.` : ""));
      setScreen(result.finding ? "Drift findings" : "Identity inventory");
      await load();
    });
  }

  async function configureAWS() {
    await perform(async () => {
      const status = await api<AWSStatus>("/aws/config", {
        method: "PUT",
        body: JSON.stringify({ region: awsRegion, profile_name: awsProfile.trim() || null }),
      });
      setAWSStatus(status);
      setNotice("AWS region and optional profile saved. No credentials or secret keys were stored.");
    });
  }

  async function testAWS() {
    await perform(async () => {
      const result = await api<AWSStatus & { live_aws_test?: boolean }>("/aws/test", { method: "POST" });
      setAWSStatus({
        ...awsStatus,
        ...result,
        last_error: (result as AWSStatus & { error?: string }).error ?? null,
      });
      setNotice(result.status === "connected"
        ? `AWS credential chain validated for account ${result.account_id ?? "unknown"} in ${result.region}.`
        : `AWS connection not available: ${(result as AWSStatus & { error?: string }).error ?? result.status}.`);
      await load();
    });
  }

  async function collectAWS() {
    await perform(async () => {
      const result = await api<AWSCollection & { data?: unknown }>("/aws/collect", {
        method: "POST",
        body: JSON.stringify({ role_name: selectedAWSRole || null }),
      });
      setNotice(result.status === "failed"
        ? `AWS collection failed. ${result.errors.map(error => String(error)).join(", ")}`
        : `AWS collection ${result.status}: ${result.identities_discovered} roles and ${result.policies_collected} policies processed. Source: AWS-COLLECTED.`);
      await load();
    });
  }

  async function viewPolicyVersions(runId: string) {
    await perform(async () => {
      const result = await api<{ items: AWSPolicyVersion[] }>(
        `/aws/collections/${encodeURIComponent(runId)}/policy-versions`,
      );
      setSelectedAWSRun(runId);
      setAWSPolicyVersions(result.items);
      setNotice(`${result.items.length} managed policy versions retained for collection ${runId}.`);
    });
  }

  async function uploadCloudTrail() {
    if (!cloudTrailFile) {
      setError("Choose a CloudTrail JSON file before uploading.");
      return;
    }
    await perform(async () => {
      const form = new FormData();
      form.append("file", cloudTrailFile);
      const result = await api<{
        accepted: number; duplicates: number; invalid: number; source: string; errors: unknown[];
      }>("/cloudtrail/upload", {
        method: "POST",
        body: form,
      });
      setCloudTrailFile(null);
      const firstError = result.errors[0];
      const firstErrorText = typeof firstError === "object" && firstError !== null && "error" in firstError
        ? String(firstError.error)
        : String(firstError ?? "unknown");
      setNotice(
        `${result.accepted} CloudTrail events accepted, ${result.duplicates} duplicates, ${result.invalid} invalid. ` +
        (result.invalid ? `First error: ${firstErrorText}. ` : "") +
        "Source: CLOUDTRAIL-UPLOAD.",
      );
      await load();
    });
  }

  async function updateTrustFinding(finding: TrustDriftFinding, status: TrustDriftFinding["status"]) {
    await perform(async () => {
      const result = await api<TrustDriftFinding>(`/trust/findings/${encodeURIComponent(finding.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      setNotice(`Trust finding marked ${result.status}. No AWS trust policy was changed.`);
      await load();
    });
  }

  async function addSampleDrift() {
    if (!selected?.latest_snapshot) return;
    const document = structuredClone(selected.latest_snapshot.policy_document) as {
      Version?: string;
      Statement?: Record<string, unknown> | Record<string, unknown>[];
    };
    const statements = Array.isArray(document.Statement) ? document.Statement : document.Statement ? [document.Statement] : [];
    statements.push({ Effect: "Allow", Action: "iam:PassRole", Resource: "*" });
    document.Statement = statements;
    setPolicyText(JSON.stringify(document, null, 2));
    await submitSnapshot(document, "Synthetic sample drift");
  }

  async function updateFinding(finding: DriftFinding, status: DriftFinding["status"]) {
    await perform(async () => {
      const result = await api<DriftFinding>(`/findings/${encodeURIComponent(finding.id)}`, {
        method: "PATCH", body: JSON.stringify({ status }),
      });
      setNotice(`Finding marked ${result.status}. This is a local analyst review state; no AWS policy was changed.`);
      await load();
    });
  }

  function navigate(next: Screen) {
    setScreen(next);
    setNotice("");
    setError("");
  }

  const identityRows = identities.items.map(identity => (
    <tr key={identity.id}>
      <td><button className="text-button" onClick={() => { void openIdentity(identity); }}>{identity.name}</button><small>{identity.arn}</small>
        {identity.provider === "synthetic" && <span className="badge simulation">SYNTHETIC</span>}
        {identity.provider === "aws" && <span className="badge ready">AWS-COLLECTED</span>}</td>
      <td><span className="badge">{identity.identity_type}</span></td>
      <td>{identity.environment}</td>
      <td>{identity.owner || "Unassigned"}</td>
      <td>{identity.latest_snapshot ? `${identity.latest_snapshot.grants.length} grants` : "No snapshot"}</td>
      <td><span className={`badge ${identity.baseline ? "ready" : "unavailable"}`}>{identity.baseline ? "Baseline captured" : "Needs baseline"}</span></td>
      <td><button onClick={() => { void openIdentity(identity); }}>Review</button></td>
    </tr>
  ));
  const baselineComparison = selected?.baseline_comparison;
  const trustWarnings = [...new Set([
    ...(trustComparison?.previous?.warnings ?? []),
    ...(trustComparison?.current?.warnings ?? []),
    ...(trustComparison?.comparison?.warnings ?? []),
  ])];

  return <div className="app-shell">
    <aside className="sidebar">
      <a className="brand" href="#" onClick={event => { event.preventDefault(); navigate("Overview"); }}>
        <span className="brand-mark">A</span><span>AEGISCLOUD<small>IDENTITY DRIFT</small></span>
      </a>
      <div className="workspace"><span className="status-dot" /> LOCAL WORKSPACE <small>Synthetic-first / no cloud calls</small></div>
      <nav aria-label="Main navigation">{screens.map((item, index) =>
        <button key={item} aria-current={screen === item ? "page" : undefined} onClick={() => navigate(item)}>
          <span className="nav-icon"><NavigationIcon screen={item} /></span>
          <span className="nav-label">{item}</span>
          <span className="nav-index">{String(index + 1).padStart(2, "0")}</span>
          {item === "Drift findings" && dashboard.pending_reviews > 0 && <span className="nav-count">{dashboard.pending_reviews}</span>}
        </button>)}</nav>
      <div className="sidebar-bottom"><span className="badge simulation">LOCAL / SYNTHETIC</span>
        <p>AWS Boto3 collection, trust drift and uploaded CloudTrail evidence are integrated. Live AWS access remains opt-in.</p>
        <div className="analyst"><span>LA</span><div>Local analyst<small>Single-device workspace</small></div></div>
      </div>
    </aside>
    <div className="main-shell">
      <header className="topbar"><div className="topbar-context"><span className="live-pulse" /><span className="breadcrumb">SECURITY OPERATIONS <span>/</span> {screen.toUpperCase()}</span></div>
        <div className="top-tools"><label className="search-label"><span className="sr-only">Search identities</span>
          <input aria-label="Search identities" placeholder="Search identities..." value={search} onChange={event => setSearch(event.target.value)} />
        </label><span className="connection online"><i />Local API</span></div>
      </header>
      <main id="main">
        <div className="page-heading"><div><p className="eyebrow">AEGISCLOUD / IDENTITY DRIFT REVIEW</p>
          <h1>{screen === "Overview" ? "Permission drift, in view." : screen === "Identity inventory" ? "Identity inventory." : screen === "Demonstrations" ? "Scenario lab." : screen === "AWS integration" ? "AWS integration." : screen === "Trust drift" ? "Trust relationship drift." : screen === "CloudTrail" ? "CloudTrail investigation." : "Drift findings."}</h1>
          <p>{screen === "Overview" ? "Compare declared IAM policy grants against analyst-reviewed baselines." : screen === "Identity inventory" ? "Inspect local identities, policy snapshots and approved baselines." : screen === "Demonstrations" ? "Run repeatable synthetic IAM policy changes and reset only their generated records." : screen === "AWS integration" ? "Configure optional AWS credentials and review read-only collection history." : screen === "Trust drift" ? "Review role assumption principal and condition drift separately from permission drift." : screen === "CloudTrail" ? "Investigate uploaded IAM audit events and possible finding correlations." : "Review permission changes with explicit, rule-based risk explanations."}</p>
        </div><div className="heading-actions">
          <button onClick={() => { void refresh(); }} disabled={busy}>Refresh</button>
          <button className="primary" onClick={() => { void seedSynthetic(); }} disabled={busy}>Load synthetic sample</button>
        </div></div>
        <div className="data-banner"><span>SYNTHETIC-FIRST LOCAL MODE</span><span>No AWS calls unless explicitly tested or collected · Source labels distinguish all data</span></div>
        {error && <div role="alert" className="error">{error}<button onClick={() => { void refresh(); }}>Retry</button></div>}
        {notice && <div role="status" className="notice">{notice}</div>}
        {loading && <div role="status" className="loading">Loading identity and drift data from the local API…</div>}

        {screen === "Overview" && <section aria-label="Identity drift overview">
          <div className="metrics">
            {[
              ["Identities", dashboard.identity_count, "Normalized local inventory"],
              ["Detected drift findings", dashboard.total_findings, "All persisted findings"],
              ["High-risk findings", dashboard.high_risk_findings, `${dashboard.added_permission_count} added grants pending review`],
              ["Pending analyst reviews", dashboard.pending_reviews, `${dashboard.baseline_coverage_percent}% baseline coverage`],
            ].map(([label, value, caption], index) => <section key={String(label)} className={`metric metric-${index}`}>
              <div className="metric-top"><p>{label}</p><span className="metric-signal" aria-hidden="true" /></div>
              <strong>{value}</strong><small>{caption}</small></section>)}
          </div>
          <div className="grid-two">
            <section className="panel"><div className="section-head"><div><p className="eyebrow">REVIEW QUEUE</p><h2>Recent permission drift</h2></div>
              <button className="text-button" onClick={() => navigate("Drift findings")}>View all →</button></div>
              {findings.items.filter(item => item.status === "open").slice(0, 5).length ?
                <div className="table-scroll"><table><thead><tr><th>Identity</th><th>Risk</th><th>Changes</th><th>Status</th></tr></thead><tbody>
                  {findings.items.filter(item => item.status === "open").slice(0, 5).map(item => <tr key={item.id}>
                    <td>{item.identity_name}<small>{item.id}</small></td><td><span className={`badge ${item.risk_level}`}>{item.risk_level} / {item.risk_score}</span></td>
                    <td>+{item.added_permissions.length} / −{item.removed_permissions.length}</td><td>{item.status}</td>
                  </tr>)}
                </tbody></table></div> : <div className="empty"><span>○</span><h3>No open drift findings</h3>
                  <p>Capture a baseline for an identity, then compare a newer policy snapshot.</p></div>}
            </section>
            <section className="panel"><p className="eyebrow">CURRENT CAPABILITY BOUNDARY</p><h2>Local review, not cloud collection.</h2>
              <p>Declared policy statements are normalized, compared with baselines, and scored with explainable rules in local SQLite. Effective AWS permissions are not calculated.</p>
              <div className="model-summary"><div><span>Policy snapshots</span><span className="badge ready">Local JSON</span></div>
                <div><span>External calls / credentials</span><span className="badge ready">None</span></div>
                <div><span>Boto3 / AWS collection</span><span className="badge ready">Optional read-only</span></div>
                <div><span>Trust drift / CloudTrail upload</span><span className="badge ready">Implemented</span></div></div>
              <button className="text-button" onClick={() => navigate("Identity inventory")}>Review identities →</button>
            </section>
          </div>
          <div className="grid-two">
            <section className="panel"><p className="eyebrow">RISK DISTRIBUTION</p><h2>Findings by heuristic level</h2>
              {Object.entries(dashboard.risk_distribution).map(([level, count]) => <div className="bar-row" key={level}>
                <span>{level}</span><div className="track"><div style={{ width: `${dashboard.total_findings ? count / dashboard.total_findings * 100 : 0}%` }} /></div><strong>{count}</strong>
              </div>)}
            </section>
            <section className="panel"><p className="eyebrow">RECENT IDENTITY CHANGES</p><h2>Latest policy snapshots</h2>
              {dashboard.recent_identity_changes.length ? dashboard.recent_identity_changes.map(change =>
                <button className="timeline" key={change.snapshot_id} onClick={() => { void openIdentity({
                  id: change.identity_id, name: change.identity_name, identity_type: "workload",
                  provider: change.provider, account_id: "", arn: "", environment: "", owner: "",
                  snapshot_count: 0, latest_snapshot: null, baseline: null,
                }); }}>
                  <span>{displayTime(change.changed_at)}</span><strong>{change.identity_name} / {change.label}</strong>
                  <code>{change.grant_count} allows / {change.denial_count} denies</code>
                </button>) : <div className="empty"><p>No policy snapshots have been recorded.</p></div>}
            </section>
          </div>
        </section>}

        {screen === "Identity inventory" && <section aria-label="Identity inventory">
          <section className="panel"><div className="section-head"><div><p className="eyebrow">NORMALIZED INVENTORY</p><h2>Identities and baselines</h2></div>
            <span className="badge">{identities.total} identities</span></div>
            <div className="form-row">
              <label>Identity name<input aria-label="New identity name" value={newIdentityName} maxLength={200}
                onChange={event => setNewIdentityName(event.target.value)} placeholder="e.g. payments-worker" /></label>
              <label>Type<select aria-label="New identity type" value={newIdentityType}
                onChange={event => setNewIdentityType(event.target.value)}>
                {["workload", "role", "user", "service_account"].map(value => <option key={value}>{value}</option>)}</select></label>
              <label>Environment<input aria-label="New identity environment" value={newIdentityEnvironment} maxLength={80}
                onChange={event => setNewIdentityEnvironment(event.target.value)} /></label>
              <label>Owner<input aria-label="New identity owner" value={newIdentityOwner} maxLength={120}
                onChange={event => setNewIdentityOwner(event.target.value)} /></label>
              <button className="primary" disabled={busy || !newIdentityName.trim() || !newIdentityEnvironment.trim()}
                onClick={() => { void registerIdentity(); }}>Register local identity</button>
            </div>
            {identities.items.length ? <div className="table-scroll"><table><thead><tr><th>Identity</th><th>Type</th><th>Environment</th><th>Owner</th><th>Latest policy</th><th>Baseline</th><th>Action</th></tr></thead>
              <tbody>{identityRows}</tbody></table></div> :
              <div className="empty"><span>＋</span><h3>No identities yet</h3><p>Load the deterministic synthetic fixtures. This does not connect to AWS.</p>
                <button className="primary" onClick={() => { void seedSynthetic(); }} disabled={busy}>Load synthetic sample</button></div>}
          </section>
          {selected && <section className="panel" aria-label="Selected identity baseline review">
            <div className="section-head"><div><p className="eyebrow">BASELINE REVIEW / {selected.id}</p><h2>{selected.name}</h2></div>
              <button onClick={() => setSelected(null)}>Close</button></div>
            <div className="detail-meta"><span className="badge">{selected.identity_type}</span><span className="badge">{selected.environment}</span>
              <code>{selected.arn}</code><span>{selected.owner || "No owner assigned"}</span></div>
            <p>{selected.description || "Synthetic/local identity record."} Policy data is a declared grant snapshot, not an AWS effective-permission evaluation.</p>
            {selected.baseline_snapshot && selected.latest_snapshot && baselineComparison && <section aria-label="Baseline and current policy comparison">
              <div className="section-head"><div><p className="eyebrow">DECLARED POLICY COMPARISON</p><h3>Baseline vs current snapshot</h3></div>
                <span>{baselineComparison.added_permissions.length} added / {baselineComparison.removed_permissions.length} removed</span></div>
              <div className="change-columns">
                <div><strong>Baseline · {displayTime(selected.baseline_snapshot.created_at)}</strong>
                  {selected.baseline_snapshot.grants.map(grant => <code className={baselineComparison.removed_permissions.some(item => permissionKey(item) === permissionKey(grant)) ? "grant-removed" : ""} key={permissionKey(grant)}>
                    {baselineComparison.removed_permissions.some(item => permissionKey(item) === permissionKey(grant)) ? "− " : "  "}{permissionLabel(grant)}
                  </code>)}
                  {selected.baseline_snapshot.denials.map(grant => <code className={baselineComparison.removed_denials.some(item => permissionKey(item) === permissionKey(grant)) ? "grant-removed" : ""} key={`deny-${permissionKey(grant)}`}>
                    DENY {permissionLabel(grant)}
                  </code>)}
                </div>
                <div><strong>Current · {displayTime(selected.latest_snapshot.created_at)}</strong>
                  {selected.latest_snapshot.grants.map(grant => <code className={baselineComparison.added_permissions.some(item => permissionKey(item) === permissionKey(grant)) ? "grant-added" : ""} key={permissionKey(grant)}>
                    {baselineComparison.added_permissions.some(item => permissionKey(item) === permissionKey(grant)) ? "+ " : "  "}{permissionLabel(grant)}
                  </code>)}
                  {selected.latest_snapshot.denials.map(grant => <code className={baselineComparison.added_denials.some(item => permissionKey(item) === permissionKey(grant)) ? "grant-added" : ""} key={`deny-${permissionKey(grant)}`}>
                    DENY {permissionLabel(grant)}
                  </code>)}
                </div>
              </div>
              {(baselineComparison.scope_expansions.length > 0 || baselineComparison.scope_reductions.length > 0) &&
                <ul className="scope-change-list">
                  {baselineComparison.scope_expansions.map(item => <li key={`expanded-${permissionKey(item.from)}`}>
                    <span className="badge high">Scope expanded</span> {item.from.resource} → {item.to.resource}
                  </li>)}
                  {baselineComparison.scope_reductions.map(item => <li key={`reduced-${permissionKey(item.from)}`}>
                    <span className="badge ready">Scope reduced</span> {item.from.resource} → {item.to.resource}
                  </li>)}
                </ul>}
            </section>}
            {trustComparison && <section aria-label="Trust relationship comparison">
              <div className="section-head"><div><p className="eyebrow">TRUST RELATIONSHIP DRIFT</p><h3>Role assumption principals</h3></div>
                {trustComparison.comparison && <span className={`badge ${trustComparison.comparison.risk_level}`}>
                  {trustComparison.comparison.risk_level} · {trustComparison.comparison.risk_score}/100
                </span>}</div>
              {trustComparison.baseline_required ? <p className="warning">Capture a trust-policy baseline before trust drift comparison.</p> :
                trustComparison.comparison && <>
                  <div className="change-columns">
                    <div><strong>Added principals</strong>{trustComparison.comparison.added_principals.length ?
                      trustComparison.comparison.added_principals.map(principal =>
                        <code className={principal.kind === "wildcard" ? "grant-added" : ""} key={principal.value}>+ {principal.value} ({principal.kind})</code>) :
                      <small>No principals added</small>}</div>
                    <div><strong>Removed principals</strong>{trustComparison.comparison.removed_principals.length ?
                      trustComparison.comparison.removed_principals.map(principal =>
                        <code className="grant-removed" key={principal.value}>− {principal.value} ({principal.kind})</code>) :
                      <small>No principals removed</small>}</div>
                  </div>
                  <p><strong>Explanation:</strong> {trustComparison.comparison.explanation}</p>
                  <p><strong>Potential impact:</strong> {trustComparison.comparison.potential_security_impact}</p>
                  <p><strong>Remediation:</strong> {trustComparison.comparison.recommended_remediation}</p>
                  <p><strong>Triggered rules:</strong> {trustComparison.comparison.triggered_rules.join(", ")}</p>
                </>}
              {trustWarnings.length > 0 && <div role="note" className="warning">
                <strong>Unsupported constructs preserved, not interpreted:</strong>
                <ul>{trustWarnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
              </div>}
              {trustComparison.current && <p>
                Current trust snapshot source: <span className="badge">{trustComparison.current.source}</span>
              </p>}
              {trustComparison.previous && trustComparison.current && <details>
                <summary>Trust policy documents</summary>
                <div className="change-columns">
                  <div><strong>Baseline · {trustComparison.previous.source}</strong>
                    <pre className="json">{JSON.stringify(trustComparison.previous.trust_policy, null, 2)}</pre>
                  </div>
                  <div><strong>Current · {trustComparison.current.source}</strong>
                    <pre className="json">{JSON.stringify(trustComparison.current.trust_policy, null, 2)}</pre>
                  </div>
                </div>
              </details>}
              <div className="form-row">
                <label className="grow">Trust baseline review note<input aria-label="Trust baseline review note"
                  value={trustBaselineNote} maxLength={500}
                  onChange={event => setTrustBaselineNote(event.target.value)}
                  placeholder="Optional analyst trust review note" /></label>
                <button className="primary" disabled={busy || !trustComparison.current}
                  onClick={() => { void captureTrustBaseline(); }}>Capture trust baseline</button>
              </div>
              <label>Trust policy JSON<textarea aria-label="Trust policy JSON" value={trustPolicyText}
                rows={10} spellCheck={false} onChange={event => setTrustPolicyText(event.target.value)} /></label>
              <div className="form-row">
                <button className="primary" disabled={busy} onClick={() => { void submitTrustSnapshot(); }}>
                  Save trust policy snapshot
                </button>
                <small>Manual JSON is labeled operator-supplied. This workflow does not write to AWS.</small>
              </div>
            </section>}
            <div className="section-head"><h3>Current baseline</h3><span>{selected.baseline ? `${selected.baseline.grant_count} normalized grants · ${displayTime(selected.baseline.created_at)}` : "No baseline captured"}</span></div>
            <div className="form-row"><label className="grow">Baseline review note<input aria-label="Baseline review note" value={baselineNote} maxLength={500}
              onChange={event => setBaselineNote(event.target.value)} placeholder="Optional analyst review note" /></label>
              <button className="primary" disabled={busy || !selected.latest_snapshot} onClick={() => { void captureBaseline(); }}>Capture baseline</button></div>
            {selected.latest_snapshot?.warnings.map(warning => <p className="warning" key={warning}>{warning}</p>)}
            <label>IAM policy JSON<textarea aria-label="IAM policy JSON" value={policyText} rows={13} spellCheck={false}
              onChange={event => setPolicyText(event.target.value)} /></label>
            <div className="form-row"><button className="primary" disabled={busy} onClick={() => { void submitSnapshot(); }}>Save and compare snapshot</button>
              <button disabled={busy || !selected.baseline} onClick={() => { void addSampleDrift(); }}>Add sample drift</button>
              <small>Changes are stored locally; the baseline is unchanged until recaptured.</small></div>
            <h3>Latest normalized grants</h3>
            {selected.latest_snapshot?.grants.length ? <div className="grant-list">{selected.latest_snapshot.grants.map(grant =>
              <div key={permissionKey(grant)}><code>{grant.action}</code><span>→</span><code>{grant.resource}{grant.condition ? ` / ${JSON.stringify(grant.condition)}` : ""}</code></div>)}
            </div> : <div className="empty"><p>No valid policy snapshot is stored for this identity.</p></div>}
            {selected.snapshots && selected.snapshots.length > 1 && <details><summary>Snapshot history ({selected.snapshots.length})</summary>
              <ol>{selected.snapshots.map(snapshot => <li key={snapshot.id}>{snapshot.label} · {displayTime(snapshot.created_at)} · {snapshot.grants.length} grants</li>)}</ol>
            </details>}
          </section>}
        </section>}

        {screen === "Drift findings" && <section aria-label="Drift findings">
          <section className="panel"><div className="section-head"><div><p className="eyebrow">ANALYST REVIEW QUEUE</p><h2>Permission changes from baseline</h2></div>
            <div className="heading-actions"><label>Finding status<select aria-label="Finding status filter" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
              <option value="">All statuses</option>{["open", "approved", "dismissed", "resolved"].map(value => <option key={value}>{value}</option>)}</select></label>
              <a className="button" href="/api/findings/export?format=csv" download>Export CSV</a>
              <a className="button" href="/api/findings/export?format=json" download>Export JSON</a></div>
          </div>
            {findings.items.length ? <div className="finding-list">{findings.items.map(finding =>
              <article className="finding" key={finding.id}>
                <div className="section-head"><div><p className="eyebrow">{finding.identity_name} / {finding.id}</p>
                  <h3>{finding.added_permissions.length} added · {finding.removed_permissions.length} removed permission(s)</h3></div>
                  <span className={`badge ${finding.risk_level}`}>{finding.risk_level} · {finding.risk_score}/100</span></div>
                <p className="muted">Baseline {displayTime(finding.baseline_at)} · Snapshot {displayTime(finding.snapshot_at)}</p>
                <div className="change-columns"><div><strong>Added</strong>{finding.added_permissions.length ?
                    finding.added_permissions.map(grant => <code key={permissionKey(grant)}>+ {permissionLabel(grant)}</code>) :
                  <small>No added grants</small>}</div>
                  <div><strong>Removed</strong>{finding.removed_permissions.length ?
                    finding.removed_permissions.map(grant => <code key={permissionKey(grant)}>− {permissionLabel(grant)}</code>) :
                    <small>No removed grants</small>}</div></div>
                {(finding.added_denials.length > 0 || finding.removed_denials.length > 0) && <div className="change-columns">
                    <div><strong>Explicit Deny added</strong>{finding.added_denials.map(grant => <code key={permissionKey(grant)}>DENY + {permissionLabel(grant)}</code>)}</div>
                    <div><strong>Explicit Deny removed</strong>{finding.removed_denials.map(grant => <code key={permissionKey(grant)}>DENY − {permissionLabel(grant)}</code>)}</div>
                </div>}
                <div className="reason-list"><strong>Why this score</strong><p>{finding.risk_reason}</p>
                    <h4>Potential security impact</h4><p>{finding.potential_security_impact}</p>
                    <h4>Recommended remediation</h4><p>{finding.recommended_remediation}</p>
                    <strong>Triggered rules</strong>{finding.reasons.map(reason =>
                      <p key={reason.rule_id}><span className="badge">{reason.rule_id} · +{reason.points}</span> {reason.explanation}</p>)}
                </div>
                <div className="form-row"><span className={`badge ${finding.status}`}>Status: {finding.status}</span>
                  {finding.status !== "approved" && <button disabled={busy} onClick={() => { void updateFinding(finding, "approved"); }}>Approve review</button>}
                  {finding.status !== "dismissed" && <button disabled={busy} onClick={() => { void updateFinding(finding, "dismissed"); }}>Dismiss</button>}
                  {finding.status !== "open" && <button disabled={busy} onClick={() => { void updateFinding(finding, "open"); }}>Reopen</button>}
                </div>
              </article>)}</div> :
              <div className="empty"><span>○</span><h3>{statusFilter ? "No findings match this status" : "No drift comparisons yet"}</h3>
                <p>Load synthetic identities, capture a baseline, then submit a changed policy snapshot to create explainable findings.</p>
                <button onClick={() => navigate("Identity inventory")}>Review identity inventory</button></div>}
          </section>
        </section>}
        {screen === "AWS integration" && <section aria-label="AWS integration">
          <div className="grid-two">
            <section className="panel">
              <div className="section-head"><div><p className="eyebrow">AWS CONNECTION</p><h2>Credential provider connection</h2></div>
                <span className={`badge ${awsStatus.status === "connected" ? "ready" : awsStatus.status === "error" || awsStatus.status === "missing_credentials" ? "unavailable" : ""}`}>
                  {awsStatus.status.replaceAll("_", " ").toUpperCase()}
                </span></div>
              <p>Uses the standard AWS credential provider chain. AegisCloud never asks for or stores secret access keys.</p>
              <div className="form-row">
                <label>Region<input aria-label="AWS region" value={awsRegion} maxLength={80} onChange={event => setAWSRegion(event.target.value)} /></label>
                <label>AWS profile (optional)<input aria-label="AWS profile" value={awsProfile} maxLength={200} onChange={event => setAWSProfile(event.target.value)} placeholder="Leave blank for provider chain" /></label>
              </div>
              <div className="form-row">
                <button className="primary" disabled={busy} onClick={() => { void configureAWS(); }}>Save AWS configuration</button>
                <button disabled={busy} onClick={() => { void testAWS(); }}>Test credential availability</button>
                <button disabled={busy || awsStatus.status !== "connected"} onClick={() => { void collectAWS(); }}>
                  {selectedAWSRole ? `Collect ${selectedAWSRole}` : "Collect all accessible roles"}
                </button>
              </div>
              {awsStatus.status === "connected" && <div className="form-row">
                <label className="grow">IAM role<select aria-label="IAM role to collect" value={selectedAWSRole}
                  onChange={event => setSelectedAWSRole(event.target.value)}>
                  <option value="">All accessible roles</option>
                  {awsRoles.map(role => <option key={role.name} value={role.name}>{role.name}</option>)}
                </select></label>
              </div>}
              {awsStatus.status === "connected" && awsRoles.length === 0 && !error &&
                <p className="muted">No IAM roles were returned by the configured AWS account.</p>}
              {selectedAWSRole && awsRoles.find(role => role.name === selectedAWSRole) && (() => {
                const role = awsRoles.find(item => item.name === selectedAWSRole)!;
                return <div className="model-summary" role="region" aria-label="Selected AWS role metadata">
                  <div><span>Role ARN</span><code>{role.arn || "Unavailable"}</code></div>
                  <div><span>Role ID</span><code>{role.role_id || "Unavailable"}</code></div>
                  <div><span>Path</span><code>{role.path || "/"}</code></div>
                  <div><span>Created</span><code>{displayTime(role.create_date)}</code></div>
                  <div><span>Description</span><code>{role.description || "No description"}</code></div>
                </div>;
              })()}
              <div className="model-summary">
                <div><span>Account</span><code>{awsStatus.account_id || "Not verified"}</code></div>
                <div><span>Credential source</span><code>{awsStatus.credential_source}</code></div>
                <div><span>Last successful connection</span><code>{displayTime(awsStatus.last_successful_connection_at)}</code></div>
                <div><span>Last collection</span><code>{displayTime(awsStatus.last_collection_at)}</code></div>
                <div><span>Secret keys stored</span><code>{String(awsStatus.secret_keys_stored)}</code></div>
              </div>
              {awsStatus.last_error && <p className="warning">{awsStatus.last_error}</p>}
              {awsStatus.status !== "connected" && <p className="muted">Live collection remains optional. Synthetic and mocked workflows continue normally.</p>}
            </section>
            <section className="panel">
              <p className="eyebrow">SOURCE LABELS</p><h2>Accurate data provenance</h2>
              <div className="model-summary">
                <div><span><b>SYNTHETIC</b></span><span className="badge simulation">Generated demonstrations</span></div>
                <div><span><b>MOCKED</b></span><span className="badge medium">Mock AWS/test fixture</span></div>
                <div><span><b>AWS-COLLECTED</b></span><span className="badge ready">Read-only live collection</span></div>
                <div><span><b>CLOUDTRAIL-UPLOAD</b></span><span className="badge">Uploaded log evidence</span></div>
              </div>
            </section>
          </div>
          <section className="panel">
            <div className="section-head"><div><p className="eyebrow">IAM COLLECTION HISTORY</p><h2>Read-only AWS collection runs</h2></div>
              <span className="badge">{awsCollections.total} runs</span></div>
            {awsCollections.items.length ? <div className="table-scroll"><table><thead><tr><th>Run</th><th>Source</th><th>Status</th><th>Account / region</th><th>Roles / policies</th><th>Policy versions</th><th>Failures</th><th>Started</th><th>Details</th></tr></thead><tbody>
              {awsCollections.items.map(run => <tr key={run.id}>
                <td><code>{run.id}</code></td>
                <td><span className={`badge ${run.source === "aws-collected" ? "ready" : "medium"}`}>{run.source === "aws-collected" ? "AWS-COLLECTED" : run.source.toUpperCase()}</span></td>
                <td><span className={`badge ${run.status === "complete" || run.status === "success" ? "ready" : run.status === "failed" ? "unavailable" : "medium"}`}>{run.status}</span></td>
                <td>{run.account_id || "unknown"}<small>{run.region}</small></td>
                <td>{run.identities_discovered} / {run.policies_collected}</td>
                <td>{run.policy_versions_collected}</td>
                <td>{run.failure_count}{run.errors.length > 0 &&
                  <details><summary>View errors</summary>
                    <ul>{run.errors.map((item, index) =>
                      <li key={index}>{typeof item === "object" && item !== null && "error" in item
                        ? String(item.error)
                        : String(item)}</li>)}</ul>
                  </details>}</td>
                <td>{displayTime(run.started_at)}</td>
                <td><button disabled={busy} onClick={() => { void viewPolicyVersions(run.id); }}>View versions</button></td>
              </tr>)}
            </tbody></table></div> : <div className="empty"><p>No AWS collection runs have been recorded.</p></div>}
            {selectedAWSRun && <section aria-label="Collected managed policy versions">
              <div className="section-head"><div><p className="eyebrow">HISTORICAL POLICY VERSIONS</p>
                <h3>Collection {selectedAWSRun}</h3></div>
                <span className="badge">{awsPolicyVersions.length} versions</span></div>
              {awsPolicyVersions.length ? <div className="table-scroll"><table><thead><tr>
                <th>Role</th><th>Policy</th><th>Version</th><th>Default</th><th>Collected</th>
              </tr></thead><tbody>{awsPolicyVersions.map(version =>
                <tr key={version.id}>
                  <td><code>{version.role_arn}</code></td>
                  <td><code>{version.policy_name}</code><small>{version.policy_arn}</small></td>
                  <td><code>{version.version_id}</code></td>
                  <td><span className={`badge ${version.is_default ? "ready" : ""}`}>
                    {version.is_default ? "ACTIVE DEFAULT" : "HISTORICAL"}
                  </span></td>
                  <td>{displayTime(version.collected_at)}</td>
                </tr>)}</tbody></table></div> :
                <div className="empty"><p>No managed policy versions were retained for this run.</p></div>}
            </section>}
          </section>
        </section>}
        {screen === "Trust drift" && <section aria-label="Trust relationship analysis">
          <section className="panel">
            <div className="section-head"><div><p className="eyebrow">TRUST POLICY DRIFT</p><h2>Role assumption relationship findings</h2></div>
              <span className="badge">{trustFindings.total} findings</span></div>
            {trustFindings.items.length ? <div className="finding-list">{trustFindings.items.map(finding =>
              <article className="finding" key={finding.id}>
                <div className="section-head"><div><p className="eyebrow">{finding.identity_name} / {finding.id}</p>
                  <h3>{finding.drift_category}</h3></div><span className={`badge ${finding.risk_level}`}>{finding.risk_level} · {finding.risk_score}/100</span></div>
                <p><span className={`badge ${finding.source === "aws-collected" ? "ready" : finding.source === "mocked" ? "medium" : "simulation"}`}>
                  {finding.source === "aws-collected" ? "AWS-COLLECTED" : finding.source.toUpperCase()}
                </span></p>
                <div className="change-columns">
                  <div><strong>Added principals</strong>{finding.added_principals.map(principal =>
                    <code className={principal.kind === "wildcard" ? "grant-added" : ""} key={principal.value}>+ {principal.value} ({principal.kind})</code>)}</div>
                  <div><strong>Removed principals</strong>{finding.removed_principals.map(principal =>
                    <code className="grant-removed" key={principal.value}>− {principal.value} ({principal.kind})</code>)}</div>
                </div>
                <div className="reason-list">
                  <strong>Triggered rules</strong><p>{finding.triggered_rules.join(", ")}</p>
                  <h4>Explanation</h4><p>{finding.explanation}</p>
                  <h4>Potential security impact</h4><p>{finding.potential_security_impact}</p>
                  <h4>Recommended remediation</h4><p>{finding.recommended_remediation}</p>
                </div>
                {finding.related_cloudtrail.length > 0 && <div className="reason-list"><strong>Possible CloudTrail evidence</strong>
                  {finding.related_cloudtrail.map(event => <p key={event.event_id}><code>{event.event_name}</code> · {event.event_id} · {displayTime(event.event_time)} · {event.match_type}
                    <br />{event.explanation}</p>)}</div>}
                <div className="form-row"><span className={`badge ${finding.status}`}>Status: {finding.status}</span>
                  {finding.status !== "reviewed" && <button disabled={busy} onClick={() => { void updateTrustFinding(finding, "reviewed"); }}>Mark reviewed</button>}
                  {finding.status !== "accepted" && <button disabled={busy} onClick={() => { void updateTrustFinding(finding, "accepted"); }}>Accept risk</button>}
                  {finding.status !== "resolved" && <button disabled={busy} onClick={() => { void updateTrustFinding(finding, "resolved"); }}>Resolve</button>}
                  {finding.status !== "dismissed" && <button disabled={busy} onClick={() => { void updateTrustFinding(finding, "dismissed"); }}>Dismiss</button>}</div>
              </article>)}</div> :
              <div className="empty"><p>No trust-policy drift findings are recorded.</p></div>}
          </section>
        </section>}
        {screen === "CloudTrail" && <section aria-label="CloudTrail investigation">
          <section className="panel">
            <div className="section-head"><div><p className="eyebrow">CLOUDTRAIL-UPLOAD</p><h2>Import IAM audit events</h2></div>
              <span className="badge">UPLOADED JSON ONLY</span></div>
            <p>Upload a CloudTrail JSON object, event array, or response containing a <code>Records</code> array. Live CloudTrail monitoring is not implied.</p>
            <div className="form-row">
              <label>CloudTrail JSON file<input aria-label="CloudTrail JSON file" type="file" accept=".json,application/json"
                onChange={event => setCloudTrailFile(event.target.files?.[0] ?? null)} /></label>
              <button className="primary" disabled={busy || !cloudTrailFile} onClick={() => { void uploadCloudTrail(); }}>Upload and analyze</button>
            </div>
          </section>
          <section className="panel">
            <div className="section-head"><div><p className="eyebrow">EVENT HISTORY</p><h2>Uploaded CloudTrail records</h2></div>
              <span className="badge">{cloudTrailEvents.total} events</span></div>
            {cloudTrailEvents.items.length ? <div className="table-scroll"><table><thead><tr><th>Event</th><th>Time</th><th>Actor</th><th>Account</th><th>Target</th><th>Source IP</th><th>Evidence quality</th></tr></thead><tbody>
              {cloudTrailEvents.items.map(event => <tr key={event.id}>
                <td><strong>{event.event_name}</strong><small>{event.event_id || event.id}</small></td>
                <td>{displayTime(event.event_time)}</td><td><code>{event.actor_arn || "unknown"}</code></td>
                <td>{event.aws_account_id || "unknown"}</td><td><code>{event.target_resource || "not provided"}</code></td>
                <td>{event.source_ip || "unknown"}</td>
                <td><span className={`badge ${event.validation_status === "complete" ? "ready" : "medium"}`}>
                  {event.validation_status}
                </span>{event.missing_fields.length > 0 &&
                  <small>Missing: {event.missing_fields.join(", ")}</small>}
                  {event.warnings.map(warning => <small key={warning}>{warning}</small>)}</td>
              </tr>)}
            </tbody></table></div> : <div className="empty"><p>No CloudTrail JSON events have been uploaded.</p></div>}
          </section>
        </section>}
        {screen === "Demonstrations" && <section aria-label="Synthetic security scenarios">
          <section className="panel"><div className="section-head"><div><p className="eyebrow">SCENARIO LAB</p><h2>Repeatable synthetic demonstrations</h2></div>
            <span className="badge simulation">SYNTHETIC ONLY</span></div>
            <p>Each run writes a tagged identity, baseline, current snapshot, optional finding, and audit event to SQLite. No AWS calls are made.</p>
            <div className="form-row"><label>Confirm demo reset<input aria-label="Demo reset confirmation" value={resetConfirmation}
              onChange={event => setResetConfirmation(event.target.value)} placeholder="Type RESET DEMO" /></label>
              <button disabled={busy || resetConfirmation !== "RESET DEMO"} onClick={() => { void resetScenarios(); }}>Reset scenario data</button>
              <small>Only scenario-tagged identities, snapshots, baselines, and findings are removed. Audit history and other records remain.</small></div>
          </section>
          {scenarioRun && <section className="panel" role="status" aria-label="Scenario run result">
            <div className="section-head"><div><p className="eyebrow">LATEST RUN / {scenarioRun.scenario.id}</p><h2>{scenarioRun.scenario.name}</h2></div>
              <span className={`badge ${scenarioRun.comparison.risk_level}`}>{scenarioRun.comparison.risk_level} · {scenarioRun.comparison.risk_score}/100</span></div>
            <p><strong>Identity:</strong> {scenarioRun.identity.name} ({scenarioRun.identity.id}) · synthetic scenario</p>
            <p><strong>Observed:</strong> {scenarioRun.comparison.added_permissions.length} Allow added, {scenarioRun.comparison.removed_permissions.length} Allow removed,
              {" "}{scenarioRun.comparison.added_denials.length} Deny added, {scenarioRun.comparison.removed_denials.length} Deny removed.</p>
            <p><strong>Expected:</strong> {scenarioRun.scenario.expected.explanation}</p>
            <p><strong>Actual risk reason:</strong> {scenarioRun.comparison.risk_reason}</p>
            {scenarioRun.finding && <button onClick={() => navigate("Drift findings")}>Review generated finding</button>}
          </section>}
          <div className="scenario-grid">{scenarios.map(scenario => <article className="panel scenario-card" key={scenario.id}>
            <div className="section-head"><div><span className="badge simulation">SYNTHETIC</span><p className="eyebrow">{scenario.id}</p><h2>{scenario.name}</h2></div>
              <span className={`badge ${scenario.expected.risk_level}`}>Expected {scenario.expected.risk_level} · {scenario.expected.risk_score}</span></div>
            <p>{scenario.description}</p>
            <p><strong>Identity:</strong> {scenario.identity.name} · {scenario.identity.identity_type} · {scenario.identity.environment} · {scenario.identity.owner}</p>
            <details><summary>Baseline, modified policy, expected drift and risk</summary>
              <div className="scenario-policies">
                <div><strong>Baseline policy</strong><pre>{JSON.stringify(scenario.baseline_policy, null, 2)}</pre></div>
                <div><strong>Modified policy</strong><pre>{JSON.stringify(scenario.modified_policy, null, 2)}</pre></div>
              </div>
              <p><strong>Expected added grants:</strong> {scenario.expected.added_permissions.map(permissionLabel).join("; ") || "none"}</p>
              <p><strong>Expected removed grants:</strong> {scenario.expected.removed_permissions.map(permissionLabel).join("; ") || "none"}</p>
              <p><strong>Expected triggered rules:</strong> {scenario.expected.triggered_rules.join(", ")}</p>
              <p><strong>Expected explanation:</strong> {scenario.expected.explanation}</p>
            </details>
            <button className="primary" disabled={busy} onClick={() => { void runScenario(scenario); }}>Run scenario</button>
          </article>)}</div>
        </section>}
        <footer className="page-footer"><span>AEGISCLOUD / LOCAL IAM POLICY DRIFT</span><span>SYNTHETIC MODE · NO EXTERNAL SERVICES</span></footer>
      </main>
    </div>
  </div>;
}
