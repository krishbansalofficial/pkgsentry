import { describe, expect, it } from "vitest";
import { MARKER, renderComment } from "../src/comment";

const base = { known: true, reasons: [], label: null, status: "scored" };

describe("renderComment", () => {
  it("flags risky deps first and escapes markdown", () => {
    const body = renderComment(
      [
        { ...base, ecosystem: "npm", name: "safe", version: "1.0.0", score: 0.01 },
        { ...base, ecosystem: "npm", name: "evil", version: "6.6.6", score: 0.97, reasons: [{ text: "runs `curl | sh` <x>" }] },
      ],
      "https://pkgsentry.dev",
    )!;
    expect(body.startsWith(MARKER)).toBe(true);
    expect(body).toContain("found 1 risky dependency");
    expect(body.indexOf("evil")).toBeLessThan(body.indexOf("safe"));
    expect(body).not.toContain("<x>");
    expect(body).toContain("https://pkgsentry.dev/package/npm/evil/6.6.6");
  });

  it("notes pending analysis", () => {
    const body = renderComment([{ ...base, known: false, ecosystem: "pypi", name: "new", version: null, score: null, status: "unknown" }], "u")!;
    expect(body).toContain("being analyzed");
    expect(body).toContain("no risky dependencies");
  });

  it("returns null for no deps", () => expect(renderComment([], "u")).toBeNull());
});
