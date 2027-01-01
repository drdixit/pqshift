"""Exports pqshift scan and ranking results to CycloneDX 1.6 CBOM and SARIF 2.1.0 JSON."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as pkg_version

from pqshift import rules
from pqshift.scanner import Finding, Site
from pqshift.workspace import Workspace

try:
    _TOOL_VERSION = pkg_version("pqshift")
except PackageNotFoundError:
    _TOOL_VERSION = "0.1.0"

CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

_ROLE_TO_PRIMITIVE = {
    rules.ENCRYPTS: "pke",
    rules.AGREES: "key-agree",
    rules.SIGNS: "signature",
}
_CATEGORY_TO_PRIMITIVE = {
    "kem": "pke",
    "key-exchange": "key-agree",
    "signature": "signature",
    "certificate": "signature",
}
_ALGO_PRIMITIVE = {
    "Ed25519": "signature",
    "Ed448": "signature",
    "DSA": "signature",
    "ECDSA": "signature",
    "Classical signature": "signature",
    "X25519": "key-agree",
    "X448": "key-agree",
    "Diffie-Hellman": "key-agree",
    "ECDH": "key-agree",
    "TLS key exchange": "key-agree",
}
_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _is_secret_finding(site: Site, finding: Finding) -> bool:
    """True when exporting snippet text could leak private key material."""
    upper = finding.snippet.upper()
    return (
        site.action == rules.KEY
        or bool(rules.SAVED_KEY.match(finding.rule))
        or "PRIVATE KEY" in upper
        or "BEGIN " in upper
    )


def _primitive(roles: list[str]) -> str:
    for role in (rules.ENCRYPTS, rules.AGREES, rules.SIGNS):
        if role in roles:
            return _ROLE_TO_PRIMITIVE[role]
    return "other"


def _algo_primitive(site: Site, algo: str) -> str:
    if algo in _ALGO_PRIMITIVE:
        return _ALGO_PRIMITIVE[algo]
    upper = algo.upper()
    if upper.startswith("ML-KEM"):
        return "pke"
    if upper.startswith("ML-DSA"):
        return "signature"
    matched = [f for f in site.findings if f.algorithm == algo and f.category in _CATEGORY_TO_PRIMITIVE]
    specific = [f for f in matched if f.rule == "pqshift-padding-or-curve-use" or not rules.AMBIGUOUS.search(f.rule)]
    for f in (specific or matched):
        return _CATEGORY_TO_PRIMITIVE[f.category]
    return _primitive(site.roles)


def to_cyclonedx(space: Workspace, timestamp: str | None = None) -> dict:
    """Build a deterministic CycloneDX 1.6 CBOM document from the workspace scan."""
    tool = {"type": "application", "name": "pqshift", "version": _TOOL_VERSION}
    metadata: dict = {
        "component": {"type": "application", "name": space.project.name},
        "tools": {"components": [tool]},
    }
    if timestamp is not None:
        metadata["timestamp"] = timestamp

    components = []
    for item in sorted(space.ranked, key=lambda r: (r.site.path, -r.score)):
        site = item.site
        band = "Upgraded" if site.legacy_only else item.band
        occurrences = []
        for finding in sorted(site.findings, key=lambda f: (f.file, f.line, f.rule)):
            occ: dict = {"location": finding.file, "line": max(1, finding.line)}
            if finding.snippet and not _is_secret_finding(site, finding):
                occ["additionalContext"] = finding.snippet
            occurrences.append(occ)

        for algo in sorted(site.algorithms):
            primitive = _algo_primitive(site, algo)
            component: dict = {
                "type": "cryptographic-asset",
                "bom-ref": f"{site.path}:{algo}",
                "name": algo,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": primitive},
                },
                "properties": [
                    {"name": "pqshift:score", "value": str(item.score)},
                    {"name": "pqshift:band", "value": band},
                    {"name": "pqshift:action", "value": site.action},
                    {"name": "pqshift:upgraded", "value": "true" if site.legacy_only else "false"},
                ],
            }
            if occurrences:
                component["evidence"] = {"occurrences": occurrences}
            components.append(component)

    return {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def to_sarif(space: Workspace) -> dict:
    """Build a deterministic SARIF 2.1.0 document from the workspace scan."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    entries = [
        (item, finding)
        for item in space.ranked
        for finding in item.site.findings
    ]
    entries.sort(key=lambda pair: (pair[1].file, pair[1].line, pair[1].rule, pair[0].site.path))

    for item, finding in entries:
        site = item.site
        level = _SEVERITY_TO_LEVEL.get(finding.severity, "warning")
        band = "Upgraded" if site.legacy_only else item.band
        rules_by_id.setdefault(
            finding.rule,
            {
                "id": finding.rule,
                "shortDescription": {"text": finding.message},
                "defaultConfiguration": {"level": level},
            },
        )
        region: dict = {"startLine": max(1, finding.line)}
        if finding.snippet and not _is_secret_finding(site, finding):
            region["snippet"] = {"text": finding.snippet}

        results.append(
            {
                "ruleId": finding.rule,
                "level": level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "score": item.score,
                    "band": band,
                    "action": site.action,
                    "upgraded": site.legacy_only,
                },
            }
        )

    driver_rules = [rules_by_id[rule_id] for rule_id in sorted(rules_by_id)]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqshift",
                        "version": _TOOL_VERSION,
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }
