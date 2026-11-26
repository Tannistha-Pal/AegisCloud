import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it("preserves a note drafted while an assignment update is in flight", async () => {
  const incident = {
    id: "inc-test", title: "Repeated authentication failures", entity: "host-a",
    first_seen: "2026-11-18T00:00:00Z", last_seen: "2026-11-18T00:00:00Z",
    status: "open", assignee: "", severity: "high", risk: 70, event_count: 1,
    components: { strongest_detector: 70 }, uncertainty: "Review required", notes: [],
    events: [], detections: [],
  };
  let finishUpdate: ((value: Response) => void) | undefined;
  const response = (value: unknown) => new Response(JSON.stringify(value));
  vi.stubGlobal("WebSocket", class { close() {} });
  vi.stubGlobal("fetch", vi.fn((path: string, init?: RequestInit) => {
    if (path === "/api/incidents/inc-test" && init?.method === "PATCH") {
      return new Promise<Response>(resolve => { finishUpdate = resolve; });
    }
    if (path === "/api/incidents/inc-test") return Promise.resolve(response(incident));
    if (path.startsWith("/api/incidents?")) return Promise.resolve(response({ items: [incident], total: 1 }));
    if (path.startsWith("/api/overview")) return Promise.resolve(response({
      event_count: 0, active_incidents: 1, critical_incidents: 0, host_count: 1,
      sources: {}, protocols: {}, severity: {}, series: [], top_hosts: [], demo: true, events_per_minute: 0,
    }));
    if (path === "/api/health") return Promise.resolve(response({ session: "local-analyst" }));
    if (path === "/api/graph") return Promise.resolve(response({ nodes: [], edges: [], scope: "" }));
    if (path === "/api/settings") return Promise.resolve(response({ retention_days: 30, risk: { detector_weight: .75, asset_weight: .15, correlation_weight: .1 } }));
    return Promise.resolve(response({ items: [], total: 0 }));
  }));
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: incident.title }));
  fireEvent.change(await screen.findByLabelText("Assigned analyst"), { target: { value: "Operator" } });
  fireEvent.click(screen.getByRole("button", { name: "Save assignment" }));
  await waitFor(() => expect(finishUpdate).toBeDefined());
  fireEvent.change(screen.getByLabelText("Add note"), { target: { value: "Do not discard this draft" } });
  await act(async () => { finishUpdate?.(response({ ...incident, assignee: "Operator" })); });
  await screen.findByText("Incident updated.");
  expect(screen.getByLabelText("Add note")).toHaveValue("Do not discard this draft");
});
