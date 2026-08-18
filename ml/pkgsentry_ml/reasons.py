"""Human-readable reasons from feature contributions."""

TEMPLATES = {
    "has_install_hook": "runs an install-time script (preinstall/install/postinstall)",
    "n_install_hooks": "declares {v:.0f} install-time hooks",
    "install_hook_runs_node": "install hook executes a bundled JS file",
    "install_hook_shell": "install hook runs a shell pipeline",
    "setup_py_custom_cmd": "setup.py overrides install commands",
    "n_pth_files": "ships .pth files that run on interpreter start",
    "install_network": "makes network calls from install-time code",
    "install_child_process": "spawns processes from install-time code",
    "install_eval": "evaluates dynamic code at install time",
    "install_env_access": "reads environment variables at install time",
    "install_exfil_endpoints": "contacts webhook/tunnel/raw-IP endpoints at install time",
    "n_network": "uses network APIs ({v:.0f} call sites)",
    "n_child_process": "spawns child processes ({v:.0f} call sites)",
    "n_eval": "uses eval/exec ({v:.0f} call sites)",
    "n_function_ctor": "builds functions from strings (new Function)",
    "n_dynamic_import": "uses dynamic imports/require",
    "n_base64": "decodes base64 data",
    "n_hex_decode": "decodes hex-encoded data",
    "n_env_access": "reads environment variables ({v:.0f} sites)",
    "n_credential_files": "references credential files (.npmrc, .aws, .git-credentials...)",
    "n_ssh_keys": "references SSH keys",
    "n_browser_data": "references browser profile data (cookies, saved logins)",
    "n_crypto_wallets": "references crypto wallet files",
    "n_exfil_endpoints": "contains webhook/tunnel/raw-IP endpoints",
    "n_persistence": "touches persistence locations (shell rc, cron, Run keys)",
    "n_download_exec": "downloads and executes remote payloads",
    "n_obfuscation": "contains obfuscation patterns",
    "entropy_max": "contains high-entropy code (max {v:.2f} bits/byte)",
    "n_long_b64": "embeds long base64 blobs",
    "n_long_hex": "embeds long hex blobs",
    "frac_long_lines": "large share of very long (minified/packed) lines",
    "max_line_len": "very long single line ({v:.0f} chars)",
    "n_binary_files": "ships native binaries/executables",
    "n_unusual_ext": "ships unusual file types (.ps1, .bat, .vbs...)",
    "ts_lev": "name is {v:.0f} edit(s) from a popular package",
    "ts_kbd": "name is a keyboard-adjacent typo of a popular package",
    "ts_affix": "name is a popular package plus a prefix/suffix",
    "ts_sep_swap": "name swaps separators of a popular package",
    "ts_scope_squat": "popular package name under an unrelated scope",
    "version_inflated": "suspiciously high version number (dependency confusion pattern)",
    "manifest_name_mismatch": "package.json name differs from the published name",
    "desc_len": "short or missing description",
    "has_repo": "no source repository linked",
    "repo_name_sim": "linked repo name does not match the package",
    "has_readme": "no README",
    "n_files": "very few files",
    "encoder": "code model flags the install/entry code as malicious",
}
CONTEXT_TEMPLATES = {
    "new_maintainer": "a new maintainer was added in this version",
    "maintainers_replaced": "all previous maintainers were replaced",
    "publisher_not_prev_maintainer": "published by an account that did not maintain the previous version",
    "manifest_confusion": "registry metadata disagrees with the tarball's package.json (manifest confusion)",
    "is_first_version": "first ever version of the package",
}


def describe(name: str, value: float, target: str | None = None) -> str:
    t = TEMPLATES.get(name, name.replace("_", " "))
    try:
        s = t.format(v=value)
    except (ValueError, TypeError):
        s = t
    if name.startswith("ts_") and target:
        s += f" ({target})"
    return s


def from_contributions(contribs: dict[str, float], values: dict, k: int = 5) -> list[dict]:
    """Top-k positive contributions -> [{feature, text, weight}]."""
    top = sorted(((n, c) for n, c in contribs.items() if c > 0), key=lambda x: -x[1])[:k]
    return [
        {
            "feature": n,
            "text": describe(n, float(values.get(n) or 0), values.get("_ts_target")),
            "weight": round(c, 4),
        }
        for n, c in top
    ]


def from_context(ctx: dict) -> list[dict]:
    return [
        {"feature": k, "text": t, "weight": None, "context": True}
        for k, t in CONTEXT_TEMPLATES.items()
        if ctx.get(k)
    ]
