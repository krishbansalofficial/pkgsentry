// Dependency extraction for manifests touched by a PR. Pure functions: no network, easy to test.
import { parse as parseToml } from "smol-toml";

export type Ecosystem = "npm" | "pypi";
export type Dep = { ecosystem: Ecosystem; name: string; version: string | null };

export const WATCHED = ["package.json", "package-lock.json", "requirements.txt", "pyproject.toml"] as const;

export function isWatched(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  return (WATCHED as readonly string[]).includes(base) || /requirements[^/]*\.txt$/.test(base);
}

const EXACT_SEMVER = /^=?v?(\d+\.\d+\.\d+(?:-[\w.]+)?)$/;
const REQ_LINE = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|===|~=|>=|<=|>|<|!=)\s*([^\s;,#]+))?/;

function pinned(spec: string | undefined): string | null {
  const m = spec ? EXACT_SEMVER.exec(spec.trim()) : null;
  return m ? m[1] : null;
}

export function fromPackageJson(text: string): Dep[] {
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(text);
  } catch {
    return [];
  }
  const out: Dep[] = [];
  for (const key of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = j[key];
    if (deps && typeof deps === "object") {
      for (const [name, spec] of Object.entries(deps as Record<string, string>)) {
        if (typeof spec === "string" && /^(file:|link:|workspace:|git\+|github:|https?:)/.test(spec)) continue;
        out.push({ ecosystem: "npm", name, version: pinned(spec) });
      }
    }
  }
  return out;
}

export function fromPackageLock(text: string): Dep[] {
  let j: { packages?: Record<string, { version?: string; link?: boolean }>; dependencies?: Record<string, { version?: string }> };
  try {
    j = JSON.parse(text);
  } catch {
    return [];
  }
  const out: Dep[] = [];
  if (j.packages) {
    for (const [path, p] of Object.entries(j.packages)) {
      if (!path || p.link || !p.version) continue;
      const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
      out.push({ ecosystem: "npm", name, version: p.version });
    }
  } else if (j.dependencies) {
    for (const [name, p] of Object.entries(j.dependencies)) if (p.version) out.push({ ecosystem: "npm", name, version: p.version });
  }
  return out;
}

export function fromRequirements(text: string): Dep[] {
  const out: Dep[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line || line.startsWith("-") || /^[a-z+]+:\/\//i.test(line) || line.includes(" @ ")) continue;
    const m = REQ_LINE.exec(line);
    if (m) out.push({ ecosystem: "pypi", name: m[1].toLowerCase(), version: m[2] === "==" || m[2] === "===" ? m[3] : null });
  }
  return out;
}

export function fromPyproject(text: string): Dep[] {
  let t: Record<string, unknown>;
  try {
    t = parseToml(text) as Record<string, unknown>;
  } catch {
    return [];
  }
  const project = (t.project ?? {}) as { dependencies?: string[]; "optional-dependencies"?: Record<string, string[]> };
  const lines = [...(project.dependencies ?? []), ...Object.values(project["optional-dependencies"] ?? {}).flat()];
  const out = fromRequirements(lines.join("\n"));
  const poetry = ((t.tool as Record<string, unknown> | undefined)?.poetry ?? {}) as Record<string, unknown>;
  for (const key of ["dependencies", "dev-dependencies"]) {
    for (const [name, spec] of Object.entries((poetry[key] ?? {}) as Record<string, unknown>)) {
      if (name.toLowerCase() === "python") continue;
      const v = typeof spec === "string" ? spec : ((spec as { version?: string })?.version ?? "");
      out.push({ ecosystem: "pypi", name: name.toLowerCase(), version: /^\d[\w.]*$/.test(v) ? v : null });
    }
  }
  return out;
}

export function parseManifest(path: string, text: string): Dep[] {
  const base = path.split("/").pop() ?? "";
  if (base === "package.json") return fromPackageJson(text);
  if (base === "package-lock.json") return fromPackageLock(text);
  if (base === "pyproject.toml") return fromPyproject(text);
  return fromRequirements(text);
}

const key = (d: Dep) => `${d.ecosystem}:${d.name}@${d.version ?? "*"}`;

/** Dependencies that are new or whose version changed between base and head. */
export function addedDeps(path: string, baseText: string | null, headText: string): Dep[] {
  const before = new Set((baseText ? parseManifest(path, baseText) : []).map(key));
  const seen = new Set<string>();
  return parseManifest(path, headText).filter((d) => {
    const k = key(d);
    if (before.has(k) || seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
