import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { ModelMetrics } from "./ModelMetrics";

afterEach(cleanup);
it("renders only measured matrix and curve values from a bundle", () => {
  render(<ModelMetrics metrics={{ labels: ["Benign", "Attack"], confusion_matrix: [[4, 1], [2, 8]],
    binary: { pr_curve: { precision: [0.5, 1], recall: [1, 0] } } }} />);
  expect(screen.getByRole("cell", { name: "8" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Measured test precision recall curve" })).toBeInTheDocument();
});
it("does not render a curve or matrix for unavailable metrics", () => {
  render(<ModelMetrics metrics={{ status: "unavailable" }} />);
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(screen.queryByRole("img")).not.toBeInTheDocument();
  expect(screen.getByText(/Drift: not measured/)).toBeInTheDocument();
});
