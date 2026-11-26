import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";

afterEach(() => vi.unstubAllGlobals());
describe("API transport", () => {
  it("surfaces structured validation errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "Invalid timestamp" }), { status: 422 })));
    await expect(api("/events")).rejects.toThrow("Invalid timestamp");
  });
  it("does not override multipart upload boundaries", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response('{"valid":1}'));
    vi.stubGlobal("fetch", fetch);
    const body = new FormData(); body.append("file", new File(["{}"], "events.jsonl"));
    await api("/events/import", { method: "POST", body });
    expect(fetch.mock.calls[0][1].headers.has("Content-Type")).toBe(false);
  });
});
