import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { FeedClient, filterReleases } from "@/components/feed-client";
import type { Release } from "@/lib/format";

const r = (id: number, ecosystem: "npm" | "pypi", score: number): Release => ({
  id,
  ecosystem,
  name: `p${id}`,
  version: "1.0.0",
  published_at: null,
  discovered_at: "2026-01-01T00:00:00Z",
  score,
  scored_at: "2026-01-01T00:00:00Z",
  model_version: "m",
  reasons: [{ feature: "f", text: `reason ${id}`, weight: 1 }],
  label: null,
});

class FakeES {
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  addEventListener() {}
  close() {}
}
(globalThis as unknown as { EventSource: unknown }).EventSource = FakeES;

describe("feed", () => {
  it("filters by ecosystem and risk", () => {
    const rows = [r(1, "npm", 0.9), r(2, "pypi", 0.6), r(3, "npm", 0.1)];
    expect(filterReleases(rows, "all", 0).map((x) => x.id)).toEqual([1, 2, 3]);
    expect(filterReleases(rows, "npm", 0.5).map((x) => x.id)).toEqual([1]);
    expect(filterReleases(rows, "pypi", 0.8)).toEqual([]);
  });
  it("renders rows with accessible risk labels", () => {
    render(<FeedClient initial={[r(1, "npm", 0.9)]} apiUrl="http://x" />);
    expect(screen.getByText("p1")).toBeTruthy();
    expect(screen.getByLabelText(/risk high/)).toBeTruthy();
  });
});
