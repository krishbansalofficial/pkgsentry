import { describe, expect, it } from "vitest";
import { ago, fmtNum, packageHref, pct, riskLevel } from "@/lib/format";

describe("format", () => {
  it("buckets risk", () => {
    expect(riskLevel(null)).toBe("unknown");
    expect(riskLevel(0.1)).toBe("low");
    expect(riskLevel(0.5)).toBe("medium");
    expect(riskLevel(0.95)).toBe("high");
  });
  it("builds package hrefs for scoped names", () => {
    expect(packageHref({ ecosystem: "npm", name: "@scope/pkg", version: "1.0.0-beta+x" })).toBe("/package/npm/%40scope/pkg/1.0.0-beta%2Bx");
  });
  it("formats relative time and numbers", () => {
    const now = Date.parse("2026-01-01T00:10:00Z");
    expect(ago("2026-01-01T00:09:30Z", now)).toBe("30s ago");
    expect(ago("2026-01-01T00:00:00Z", now)).toBe("10m ago");
    expect(ago(null)).toBe("—");
    expect(fmtNum(12345.6)).toBe("12,346");
    expect(pct(0.1234)).toBe("12.3%");
  });
});
