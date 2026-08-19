// @vitest-environment node
import { describe, expect, it } from "vitest";
import { codeToHtml } from "shiki";

// The package page renders malware snippets via dangerouslySetInnerHTML(shiki output); shiki must escape input.
describe("shiki escaping", () => {
  it("does not pass through markup from attacker-controlled code", async () => {
    const html = await codeToHtml(`"</span><script>alert(1)</script><img src=x onerror=alert(1)>"`, {
      lang: "javascript",
      theme: "github-dark-dimmed",
    });
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).toContain("&#x3C;script>");
  });
});
