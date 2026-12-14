import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";
import type { DemoScenario, DriftFinding, IAMDashboard, IAMIdentity, PolicySnapshot } from "./iam-types";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const response = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

const snapshot: PolicySnapshot = {
  id: "pol-start", identity_id: "identity-sample", label: "Synthetic starting policy",
  created_at: "2026-12-14T00:00:00Z",
  policy_document: { Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: "sqs:ReceiveMessage", Resource: "arn:aws:sqs:local:orders" },
  ] },
  grants: [{ action: "sqs:receivemessage", resource: "arn:aws:sqs:local:orders" }],
  denials: [], warnings: [], document_hash: "hash",
};

function installWorkflowApi(scenarios: DemoScenario[] = []) {
  let seeded = false;
  let registered = false;
  let baseline = false;
  let finding: DriftFinding | null = null;
  const identity = (): IAMIdentity => ({
    id: "identity-sample", name: "sample-worker", identity_type: "workload", provider: registered ? "local" : "synthetic",
    account_id: "local", arn: "arn:aws:iam::local:role/sample-worker", environment: "test", owner: "QA",
    description: "Synthetic identity for UI verification", snapshot_count: finding ? 2 : 1,
    latest_snapshot: registered ? null : finding ? {
      ...snapshot, id: "pol-new", label: "Synthetic sample drift",
      grants: [...snapshot.grants, { action: "iam:passrole", resource: "*" }],
    } : snapshot,
    baseline: baseline ? {
      id: "base-1", identity_id: "identity-sample", snapshot_id: snapshot.id,
      created_at: "2026-12-14T00:00:00Z", note: "", grant_count: 1,
    } : null,
    baseline_snapshot: baseline ? snapshot : null,
    baseline_comparison: baseline ? {
      added_permissions: finding ? [{ action: "iam:passrole", resource: "*" }] : [],
      removed_permissions: [], added_denials: [], removed_denials: [],
      scope_expansions: [], scope_reductions: [], condition_changes: [],
      risk_score: finding ? 70 : 0, risk_level: finding ? "high" : "low",
      triggered_rules: finding ? ["IAM-PRIVILEGED-ACTION"] : ["IAM-NO-DRIFT"],
      risk_reason: finding ? "Synthetic risk reason." : "No permission changes.",
      potential_security_impact: finding ? "Possible privilege expansion." : "No impact.",
      recommended_remediation: finding ? "Constrain the role grant." : "No action required.",
      reasons: [],
    } : null,
    snapshots: [snapshot],
  });
  const dashboard = (): IAMDashboard => ({
    identity_count: seeded || registered ? 1 : 0, baselined_identity_count: baseline ? 1 : 0,
    baseline_coverage_percent: baseline ? 100 : 0, open_findings: finding ? 1 : 0,
    total_findings: finding ? 1 : 0, pending_reviews: finding?.status === "open" ? 1 : 0,
    high_risk_findings: finding ? 1 : 0, added_permission_count: finding?.status === "open" ? 1 : 0,
    last_finding_at: finding?.created_at ?? null,
    risk_distribution: { low: 0, medium: 0, high: finding ? 1 : 0, critical: 0 },
    recent_identity_changes: [], mode: "synthetic-local", aws_collection: "pending",
  });
  vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/api/dashboard") return response(dashboard());
    if (path === "/api/demo/scenarios") return response({ items: scenarios, synthetic: true });
    if (path === "/api/aws/status") return response({
      status: "not_configured", region: "us-east-1", credential_source: "provider-chain",
      account_id: null, last_successful_connection_at: null, last_collection_at: null,
      last_error: null, profile_name: null, secret_keys_stored: false,
    });
    if (path === "/api/aws/collections?page=1&size=50") return response({ items: [], total: 0, page: 1, size: 50 });
    if (path === "/api/trust/findings?page=1&size=100") return response({ items: [], total: 0, page: 1, size: 100 });
    if (path === "/api/cloudtrail/events?page=1&size=100") return response({ items: [], total: 0, page: 1, size: 100 });
    if (path === "/api/trust/identities/identity-sample/comparison") return response({
      identity_id: "identity-sample", identity_name: "sample-worker", baseline_required: true,
      previous: null, current: null, comparison: null,
    });
    if (path === "/api/demo/reset" && init?.method === "POST") {
      return response({ identities_removed: 1, snapshots_removed: 2, findings_removed: 1, audit_history_preserved: true });
    }
    if (path.startsWith("/api/identities?")) return response({ items: seeded || registered ? [identity()] : [], total: seeded || registered ? 1 : 0, page: 1, size: 100 });
    if (path === "/api/identities" && init?.method === "POST") {
      registered = true;
      return response(identity(), 201);
    }
    if (path === "/api/findings?page=1&size=100") return response({ items: finding ? [finding] : [], total: finding ? 1 : 0, page: 1, size: 100 });
    if (path === "/api/identities/seed" && init?.method === "POST") {
      seeded = true;
      return response({ created_identities: 1, created_snapshots: 1, external_calls: false });
    }
    if (path === "/api/identities/identity-sample") return response(identity());
    if (path === "/api/identities/identity-sample/baseline" && init?.method === "POST") {
      baseline = true;
      return response({ baseline: identity().baseline, message: "Baseline captured from the latest validated policy snapshot." });
    }
    if (path === "/api/identities/identity-sample/snapshots" && init?.method === "POST") {
      const body = JSON.parse(String(init.body));
      expect(body.label).toBe("Synthetic sample drift");
      finding = {
        id: "drift-1", identity_id: "identity-sample", identity_name: "sample-worker",
        baseline_id: "base-1", snapshot_id: "pol-new", baseline_at: "2026-12-14T00:00:00Z",
        snapshot_at: "2026-12-14T00:01:00Z", created_at: "2026-12-14T00:01:00Z",
        updated_at: "2026-12-14T00:01:00Z", status: "open",
        added_permissions: [{ action: "iam:passrole", resource: "*" }],
        removed_permissions: [], added_denials: [], removed_denials: [],
        risk_score: 70, risk_level: "high", triggered_rules: ["IAM-PRIVILEGED-ACTION"],
        risk_reason: "Synthetic risk reason.", potential_security_impact: "Possible privilege expansion.",
        recommended_remediation: "Constrain the role grant.",
        reasons: [{ rule_id: "IAM-PRIVILEGED-ACTION", title: "Privileged action", points: 30, explanation: "Synthetic risk reason." }],
      };
      return response({
        snapshot: { ...snapshot, id: "pol-new", label: body.label, policy_document: body.policy_document },
        baseline_required: false,
        comparison: { added_permissions: finding.added_permissions, removed_permissions: [] },
        finding, message: "Snapshot compared with baseline.",
      });
    }
    if (path === "/api/findings/drift-1" && init?.method === "PATCH") {
      finding = { ...finding!, status: JSON.parse(String(init.body)).status };
      return response(finding);
    }
    return response({ detail: `Unhandled test request: ${path}` }, 404);
  }));
}

it("renders real dashboard values and a truthful no-data state", async () => {
  installWorkflowApi();
  render(<App />);

  expect(await screen.findByText(/0% baseline coverage/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Identity inventory/ }));
  expect(await screen.findByText("No identities yet")).toBeInTheDocument();
  expect(screen.getByText(/Source labels distinguish all data/)).toBeInTheDocument();
  expect(screen.queryByText("No drift comparisons yet")).not.toBeInTheDocument();
});

it("seeds local identities, captures a baseline, compares sample drift and shows review reasons", async () => {
  installWorkflowApi();
  render(<App />);

  fireEvent.click(await screen.findByRole("button", { name: "Load synthetic sample" }));
  expect(await screen.findByText(/Synthetic local data ready/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Identity inventory/ }));
  fireEvent.click(await screen.findByRole("button", { name: "Review" }));
  expect(await screen.findByRole("heading", { name: "sample-worker" })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Capture baseline" }));
  await waitFor(() => expect(screen.getByText(/Baseline captured from the latest validated/)).toBeInTheDocument());
  expect(screen.getByText(/1 normalized grants/)).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Baseline and current policy comparison" })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Add sample drift" }));
  expect(await screen.findByText(/Finding drift-1 created/)).toBeInTheDocument();
  expect(await screen.findByText(/iam:passrole → \*/)).toBeInTheDocument();
  expect(screen.getAllByText(/Synthetic risk reason/).length).toBeGreaterThan(0);
  expect(screen.getByText("high · 70/100")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Approve review" }));
  expect(await screen.findByText(/Finding marked approved/)).toBeInTheDocument();
});

it("shows API failures and provides a retry action", async () => {
  vi.stubGlobal("fetch", vi.fn().mockImplementation(() => Promise.resolve(response({ detail: "SQLite unavailable" }, 503))));
  render(<App />);

  expect(await screen.findByRole("alert")).toHaveTextContent("SQLite unavailable");
  expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
});

it("registers a local identity through the backend", async () => {
  installWorkflowApi();
  render(<App />);

  fireEvent.click(await screen.findByRole("button", { name: /Identity inventory/ }));
  fireEvent.change(screen.getByRole("textbox", { name: "New identity name" }), { target: { value: "manual-worker" } });
  fireEvent.change(screen.getByRole("textbox", { name: "New identity owner" }), { target: { value: "Platform" } });
  fireEvent.click(screen.getByRole("button", { name: "Register local identity" }));

  expect(await screen.findByText(/Local identity registered/)).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "sample-worker" })).toBeInTheDocument();
  expect(vi.mocked(fetch)).toHaveBeenCalledWith("/api/identities", expect.objectContaining({
    method: "POST",
    body: JSON.stringify({
      name: "manual-worker", identity_type: "workload",
      environment: "development", owner: "Platform",
    }),
  }));
});

it("labels scenario data synthetic and requires the exact reset confirmation", async () => {
  const scenario: DemoScenario = {
    id: "payment-s3-expanded", name: "Payment-Service with expanded S3 access",
    description: "Adds scoped write access.",
    identity: { name: "Payment-Service", identity_type: "workload", environment: "production", owner: "Payments" },
    baseline_policy: { Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::payments-prod/invoices/*" }] },
    modified_policy: { Statement: [{ Effect: "Allow", Action: "s3:PutObject", Resource: "arn:aws:s3:::payments-prod/invoices/*" }] },
    expected: {
      added_permissions: [{ action: "s3:putobject", resource: "arn:aws:s3:::payments-prod/invoices/*" }], removed_permissions: [],
      added_denials: [], removed_denials: [], risk_score: 55, risk_level: "medium",
      triggered_rules: ["IAM-ALLOW-ADDED", "IAM-WILDCARD-RESOURCE", "IAM-DATA-WRITE", "IAM-SENSITIVE-RESOURCE"],
      explanation: "Scoped write access was added.",
    },
  };
  installWorkflowApi([scenario]);
  render(<App />);

  fireEvent.click(await screen.findByRole("button", { name: /Demonstrations/ }));
  expect(await screen.findByText(scenario.id)).toBeInTheDocument();
  expect(screen.getByText("SYNTHETIC ONLY")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: scenario.name })).toBeInTheDocument();
  const reset = screen.getByRole("button", { name: "Reset scenario data" });
  expect(reset).toBeDisabled();
  fireEvent.change(screen.getByRole("textbox", { name: "Demo reset confirmation" }), {
    target: { value: "RESET DEMO" },
  });
  expect(reset).toBeEnabled();
  fireEvent.click(reset);

  await waitFor(() => expect(vi.mocked(fetch)).toHaveBeenCalledWith("/api/demo/reset", expect.objectContaining({
    method: "POST", body: JSON.stringify({ confirm: "RESET_DEMO_SCENARIOS" }),
  })));
  expect(await screen.findByText(/Audit history and non-demo records were preserved/)).toBeInTheDocument();
});
