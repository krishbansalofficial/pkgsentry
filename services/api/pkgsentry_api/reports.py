"""Draft abuse reports for confirmed malware. PkgSentry never submits them; a human does."""

import json


def drafts(rel: dict, reasons: list[dict], snippets: list[dict], public_url: str) -> dict:
    eco, name, version = rel["ecosystem"], rel["name"], rel["version"]
    bullet = "\n".join(f"- {r['text']}" for r in reasons[:6]) or "- (see linked analysis)"
    code = (
        "\n".join(f"  {s['file']}:{s['line']}  [{s['category']}]  {s['text'][:160]}" for s in snippets[:8])
        or "  (none extracted)"
    )
    evidence = f"""Package: {name}@{version} ({eco})
Analysis: {public_url}
PkgSentry risk score: {rel["score"]:.3f} (model {rel["model_version"]}), confirmed malicious by a human reviewer.

Why it is malicious:
{bullet}

Relevant code locations (static analysis, not executed):
{code}
"""
    registry = (
        {
            "to": "https://www.npmjs.com/support (Report malware) or security@npmjs.com",
            "subject": f"Malware report: {name}@{version}",
        }
        if eco == "npm"
        else {
            "to": f"https://pypi.org/project/{name}/ -> 'Report project as malware' (or security@pypi.org)",
            "subject": f"Malware report: {name} {version}",
        }
    )
    osv_eco = "npm" if eco == "npm" else "PyPI"
    ossf = json.dumps(
        {
            "schema_version": "1.5.0",
            "id": "MAL-0000-0000",
            "summary": f"Malicious code in {name} ({osv_eco})",
            "details": (reasons[0]["text"] if reasons else "Malicious package")
            + ". Detected by PkgSentry static analysis.",
            "affected": [{"package": {"ecosystem": osv_eco, "name": name}, "versions": [version]}],
            "references": [{"type": "REPORT", "url": public_url}],
            "credits": [{"name": "PkgSentry", "type": "FINDER"}],
        },
        indent=2,
    )
    return {
        "registry": {**registry, "body": evidence},
        "ossf": {
            "to": "https://github.com/ossf/malicious-packages (open a PR adding the OSV file under osv/malicious/)",
            "subject": f"Add MAL report for {osv_eco}/{name}",
            "body": ossf,
        },
    }
