"""Scores each file out of 100. The points and their reasons are shown to the reviewer.

    40  how sensitive the data is
    35  whether it outlives today's encryption
    15  who can reach it
    10  how serious the weakness is
"""

from dataclasses import dataclass
from datetime import date

from pqshift.config import Asset, Policy, Project
from pqshift.scanner import SEVERITIES, Site

SENSITIVITY = {"restricted": 40, "confidential": 28, "internal": 14, "public": 4}
EXPOSURE = {"external": 15, "partner": 12, "internal": 5}
SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 2, "info": 0}
EXPOSURE_TEXT = {
    "external": "Crosses the public internet",
    "partner": "Shared with another firm",
    "internal": "Stays inside the bank",
}


@dataclass(frozen=True)
class Part:
    label: str
    points: int
    out_of: int
    reason: str


@dataclass(frozen=True)
class Ranked:
    site: Site
    asset: Asset
    parts: tuple[Part, ...]

    @property
    def score(self) -> int:
        return sum(part.points for part in self.parts)

    @property
    def band(self) -> str:
        return "Fix now" if self.score >= 75 else "Fix next" if self.score >= 50 else "Plan"


def _time_part(site: Site, asset: Asset, policy: Policy, year: int) -> Part:
    """Compare how long protection is needed with how long today's encryption lasts.

    This is Mosca's rule: if migration time plus the years of protection needed runs past
    the arrival of a quantum computer, the data is already at risk.
    """
    needed_until = year + policy.migration_years + asset.protect_years
    gap = needed_until - policy.quantum_year
    # 0 points when protection ends 10 years early, full points when it runs 10 years over.
    share = min(1.0, max(0.0, (gap + 10) / 20))
    if site.harvestable:
        points = round(35 * share)
        action = "Copies taken today could be read when RSA and ECC break"
    else:
        # A signature can't be forged until the computer exists, so there is less urgency.
        points = round(20 * share)
        action = "Signatures could be forged when RSA and ECC break, not before"
    if gap > 0:
        when = f"Protection is needed until {needed_until}, {gap} years past the {policy.quantum_year} estimate"
    else:
        when = f"Protection is needed until {needed_until}, within the {policy.quantum_year} estimate"
    return Part("Time", points, 35, f"{when}. {action}.")


def score(site: Site, asset: Asset, policy: Policy, year: int | None = None) -> Ranked:
    year = year or date.today().year
    worst = min((f.severity for f in site.findings), key=SEVERITIES.index)
    known = asset.data if asset.declared else "Nobody has described this file, so it is treated as restricted"
    if asset.source:
        known += f", {asset.source}"
    return Ranked(
        site,
        asset,
        (
            Part("Sensitivity", SENSITIVITY[asset.sensitivity], 40, f"{asset.sensitivity.capitalize()}. {known}."),
            _time_part(site, asset, policy, year),
            Part("Reach", EXPOSURE[asset.exposure], 15, f"{EXPOSURE_TEXT[asset.exposure]}."),
            Part("Weakness", SEVERITY[worst], 10, f"The worst problem here is rated {worst}."),
        ),
    )


def rank(project: Project, sites: list[Site], year: int | None = None) -> list[Ranked]:
    """Most urgent first. Files that only read old records go last."""
    ranked = [score(site, project.asset(site.path), project.policy, year) for site in sites]
    return sorted(ranked, key=lambda r: (r.site.legacy_only, -r.score, r.site.path))
