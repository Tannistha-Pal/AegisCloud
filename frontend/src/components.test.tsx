import { fireEvent, render, screen, cleanup } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { ThreatGraph, Trend } from "./components";

afterEach(cleanup);
it("links a graph node to its actual evidence via keyboard", () => {
  render(<ThreatGraph data={{ nodes: [{ id: "host:a", kind: "host", label: "host-a", evidence: ["evt-real"] }], edges: [], scope: "Latest events" }} />);
  fireEvent.keyDown(screen.getByRole("button", { name: "Inspect host-a" }), { key: "Enter" });
  expect(screen.getByText("evt-real")).toBeInTheDocument();
});
it("does not fabricate chart data for an empty response", () => {
  render(<Trend points={[]} />);
  expect(screen.getByText("No records match this view.")).toBeInTheDocument();
  expect(screen.queryByRole("img")).not.toBeInTheDocument();
});
