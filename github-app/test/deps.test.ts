import { describe, expect, it } from "vitest";
import { addedDeps, fromPackageLock, fromPyproject, fromRequirements, isWatched } from "../src/deps";

describe("deps", () => {
  it("detects watched manifests", () => {
    expect(isWatched("package.json")).toBe(true);
    expect(isWatched("svc/requirements-dev.txt")).toBe(true);
    expect(isWatched("README.md")).toBe(false);
  });

  it("diffs package.json: new deps and changed pins only", () => {
    const base = JSON.stringify({ dependencies: { lodash: "4.17.21", chalk: "^5.0.0" } });
    const head = JSON.stringify({ dependencies: { lodash: "4.17.21", chalk: "^5.0.0", "left-pad": "1.3.0", local: "file:../x" }, devDependencies: { vitest: "^2" } });
    expect(addedDeps("package.json", base, head)).toEqual([
      { ecosystem: "npm", name: "left-pad", version: "1.3.0" },
      { ecosystem: "npm", name: "vitest", version: null },
    ]);
  });

  it("reads lockfile v3 including scoped and nested packages", () => {
    const lock = JSON.stringify({ packages: { "": { version: "1.0.0" }, "node_modules/@a/b": { version: "2.0.0" }, "node_modules/x/node_modules/y": { version: "0.1.0" } } });
    expect(fromPackageLock(lock)).toEqual([
      { ecosystem: "npm", name: "@a/b", version: "2.0.0" },
      { ecosystem: "npm", name: "y", version: "0.1.0" },
    ]);
  });

  it("parses requirements.txt", () => {
    const txt = "# c\nrequests==2.31.0\nnumpy>=1.26 ; python_version>'3.8'\n-r other.txt\nfoo[extra]==1.0\ngit+https://x/y\n";
    expect(fromRequirements(txt)).toEqual([
      { ecosystem: "pypi", name: "requests", version: "2.31.0" },
      { ecosystem: "pypi", name: "numpy", version: null },
      { ecosystem: "pypi", name: "foo", version: "1.0" },
    ]);
  });

  it("parses PEP 621 and poetry pyproject", () => {
    const toml = `[project]\ndependencies = ["httpx==0.27.0", "rich"]\n[tool.poetry.dependencies]\npython = "^3.11"\nboto3 = "1.34.0"\n`;
    expect(fromPyproject(toml)).toEqual([
      { ecosystem: "pypi", name: "httpx", version: "0.27.0" },
      { ecosystem: "pypi", name: "rich", version: null },
      { ecosystem: "pypi", name: "boto3", version: "1.34.0" },
    ]);
  });

  it("survives garbage input", () => {
    expect(addedDeps("package.json", null, "{not json")).toEqual([]);
    expect(addedDeps("pyproject.toml", null, "[[[")).toEqual([]);
  });
});
