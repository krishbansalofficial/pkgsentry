"""Baseline B heuristics. Each returns a score in [0, 1] from the feature dict."""

import math


def install_hook(f: dict) -> float:
    return float(bool(f.get("has_install_hook") or f.get("setup_py_custom_cmd") or f.get("n_pth_files")))


def install_hook_network(f: dict) -> float:
    hook = install_hook(f)
    net = (
        f.get("install_network", 0)
        + f.get("install_download_exec", 0)
        + f.get("install_exfil_endpoints", 0)
        + f.get("install_child_process", 0)
    )
    return hook * (0.5 + 0.5 * float(net > 0)) if hook else 0.25 * float(f.get("n_network", 0) > 0)


def typosquat_only(f: dict) -> float:
    lev = f.get("ts_lev", 4)
    lev = 4 if lev is None or (isinstance(lev, float) and math.isnan(lev)) else lev
    s = max(0.0, 1 - lev / 4)
    return max(s, 0.9 * f.get("ts_affix", 0), 0.9 * f.get("ts_sep_swap", 0), 0.9 * f.get("ts_scope_squat", 0))


def combined(f: dict) -> float:
    """Live fallback before a trained model exists: hand-weighted logistic over the strongest signals."""
    z = -4.0
    z += 2.0 * install_hook(f)
    z += 1.5 * min(f.get("install_network", 0) + f.get("install_child_process", 0), 3) / 3
    z += 2.0 * min(f.get("n_exfil_endpoints", 0), 2) / 2
    z += (
        1.5
        * min(
            f.get("n_credential_files", 0)
            + f.get("n_ssh_keys", 0)
            + f.get("n_browser_data", 0)
            + f.get("n_crypto_wallets", 0),
            3,
        )
        / 3
    )
    z += 1.0 * min(f.get("n_download_exec", 0), 1)
    z += 1.0 * min(f.get("n_obfuscation", 0), 3) / 3
    z += 1.0 * typosquat_only(f)
    z += 0.5 * f.get("version_inflated", 0)
    return 1 / (1 + math.exp(-z))


BASELINES = {
    "B1 install hook present": install_hook,
    "B2 install hook + network": install_hook_network,
    "B3 typosquat distance only": typosquat_only,
}
