"""Tracks progress against the proposed RBI post-quantum consultation milestones.

Design choice: items in the "Fix now" band (score >= 75) map to the priority
deadline (default 2028-12-31), and everything else ("Fix next", "Plan", and
cleanly approved files) maps to the final wider-adoption deadline (default
2029-12-31). This reuses pqshift's existing risk band instead of inventing a
second priority rule.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date

from pqshift.config import Project
from pqshift.ranking import Ranked

PROPOSAL_NOTICE = (
    "These dates are a proposal of the RBI expert panel (December 2026). "
    "They are not final rules."
)


@dataclass(frozen=True)
class MilestoneStatus:
    key: str
    label: str
    scope: str
    deadline: date
    total: int
    upgraded: int
    remaining: int
    days_left: int
    status: str

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "scope": self.scope,
            "deadline": self.deadline.isoformat(),
            "total": self.total,
            "upgraded": self.upgraded,
            "remaining": self.remaining,
            "days_left": self.days_left,
            "status": self.status,
        }


def _status(remaining: int, days_left: int, migration_years: int) -> str:
    if remaining == 0:
        return "Done"
    if days_left < 0:
        return "Overdue"
    if days_left >= migration_years * 365:
        return "On track"
    return "At risk"


def _bucket(
    key: str,
    label: str,
    scope: str,
    deadline: date,
    items: list[Ranked],
    approved: set[str],
    extra_upgraded: int,
    migration_years: int,
    today: date,
) -> MilestoneStatus:
    total = len(items) + extra_upgraded
    upgraded = sum(1 for r in items if r.site.legacy_only or r.site.path in approved) + extra_upgraded
    remaining = total - upgraded
    days_left = (deadline - today).days
    return MilestoneStatus(
        key=key,
        label=label,
        scope=scope,
        deadline=deadline,
        total=total,
        upgraded=upgraded,
        remaining=remaining,
        days_left=days_left,
        status=_status(remaining, days_left, migration_years),
    )


def evaluate(
    project: Project,
    ranked: list[Ranked],
    approved_paths: Iterable[str] = (),
    today: date | None = None,
) -> dict:
    """Compute status for priority ('Fix now') and final ('Fix next'/'Plan') deadlines."""
    today = today or date.today()
    approved = set(approved_paths)
    ranked_paths = {r.site.path for r in ranked}
    extra_clean = sum(1 for path in approved if path not in ranked_paths)

    priority_items = [r for r in ranked if r.band == "Fix now"]
    other_items = [r for r in ranked if r.band != "Fix now"]
    years = project.policy.migration_years

    priority = _bucket(
        "priority",
        "High-priority systems",
        'Band "Fix now"',
        project.milestones.priority_deadline,
        priority_items,
        approved,
        0,
        years,
        today,
    )
    final = _bucket(
        "final",
        "Wider adoption",
        "Other items (medium-urgency, planned, and clean approvals)",
        project.milestones.final_deadline,
        other_items,
        approved,
        extra_clean,
        years,
        today,
    )
    return {
        "proposal": True,
        "notice": PROPOSAL_NOTICE,
        "today": today.isoformat(),
        "items": [priority.to_dict(), final.to_dict()],
    }
