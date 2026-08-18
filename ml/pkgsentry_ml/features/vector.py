"""Feature vector assembly. Same function for training corpus rows and live releases."""

import math
import re
from datetime import datetime

from rapidfuzz import fuzz

from . import typosquat

VERSION_MAJOR = re.compile(r"^\D*(\d+)")


def _repo_slug(url: str | None) -> tuple[str, str] | None:
    m = re.search(r"(?:github|gitlab)\.com[/:]([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$", url or "")
    return (m.group(1).lower(), m.group(2).lower()) if m else None


def manifest_features(name: str, manifest: dict) -> dict:
    bare = name.lower().split("/", 1)[-1]
    slug = _repo_slug(manifest.get("repository") or manifest.get("homepage"))
    version = str(manifest.get("version") or "")
    m = VERSION_MAJOR.match(version)
    major = int(m.group(1)) if m else 0
    mname = (manifest.get("name") or "").lower()
    return {
        "desc_len": len(manifest.get("description") or ""),
        "has_repo": int(bool(manifest.get("repository"))),
        "repo_is_github": int(slug is not None),
        # repo slug vs package name: impostors often link a popular project's repo
        "repo_name_sim": fuzz.ratio(slug[1], bare) / 100 if slug else float("nan"),
        "has_homepage": int(bool(manifest.get("homepage"))),
        "has_license": int(bool(manifest.get("license"))),
        "has_readme": int(bool(manifest.get("has_readme"))),
        "has_author": int(bool(manifest.get("author"))),
        "n_dependencies": manifest.get("n_dependencies") or 0,
        "version_major": min(major, 10_000),
        "version_inflated": int(major >= 90),  # dependency-confusion style 99.x versions
        "manifest_name_mismatch": int(
            bool(mname) and re.sub(r"[-_.]+", "-", mname) != re.sub(r"[-_.]+", "-", name.lower())
        ),
    }


def build(ecosystem: str, name: str, sandbox_result: dict) -> dict:
    """-> flat dict of model features (floats). Keys starting with '_' are context, not model inputs."""
    f: dict = {"eco_pypi": int(ecosystem == "pypi")}
    f.update(sandbox_result.get("features") or {})
    f.update(manifest_features(name, sandbox_result.get("manifest") or {}))
    f.update(typosquat.features(name, ecosystem))
    f["log_total_bytes"] = math.log1p(f.pop("total_bytes", 0))
    f["log_code_bytes"] = math.log1p(f.pop("code_bytes", 0))
    return f


def _days(a: str | None, b: str | None) -> float | None:
    if not a or not b:
        return None
    da = datetime.fromisoformat(a.replace("Z", "+00:00"))
    db_ = datetime.fromisoformat(b.replace("Z", "+00:00"))
    return round((db_ - da).total_seconds() / 86400, 2)


def context(ecosystem: str, registry_meta: dict, sandbox_result: dict) -> dict:
    """Registry-history signals. Not model inputs (the training corpus has no registry history for
    removed malware, so using them would teach the model 'missing history = malicious')."""
    m = registry_meta
    prev, cur = m.get("prev_maintainers"), m.get("maintainers") or []
    hooks_tarball = sorted(
        k for k, v in (sandbox_result.get("features") or {}).items() if k == "n_install_hooks" and v
    )
    reg_hooks = sorted(k for k in (m.get("scripts") or {}) if k in ("preinstall", "install", "postinstall"))
    slug = _repo_slug(m.get("repository"))
    return {
        "n_maintainers": len(cur),
        "new_maintainer": int(prev is not None and bool(set(cur) - set(prev))),
        "maintainers_replaced": int(prev is not None and bool(prev) and not set(cur) & set(prev)),
        "publisher_not_prev_maintainer": int(
            prev is not None and m.get("publisher") is not None and m.get("publisher") not in prev
        ),
        "package_age_days": _days(m.get("package_created"), m.get("this_version_time")),
        "days_since_prev_version": _days(m.get("prev_version_time"), m.get("this_version_time")),
        "is_first_version": int(m.get("version_index", 0) == 0),
        "n_versions": m.get("n_versions"),
        # manifest confusion: registry says no install hooks but the tarball's package.json has them
        "manifest_confusion": int(ecosystem == "npm" and bool(hooks_tarball) != bool(reg_hooks)),
        "repo_owner_is_maintainer": int(bool(slug) and slug[0] in {x.lower() for x in cur}) if slug else None,
    }
