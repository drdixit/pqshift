"""Settings for one project. Everything has a default, so a project needs no pqshift.toml.

A pqshift.toml corrects what pqshift would otherwise guess: what each file protects, how
long for, which algorithms are approved and how to run the tests.
"""

import hashlib
import os
import tomllib
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from pathlib import Path
import re

SENSITIVITIES = ("restricted", "confidential", "internal", "public")
EXPOSURES = ("external", "partner", "internal")
ENCRYPTION = ("ML-KEM-768", "ML-KEM-1024")
SIGNATURES = ("ML-DSA-65", "ML-DSA-87")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Asset:
    path: str
    data: str
    sensitivity: str
    protect_years: int
    exposure: str
    stored: bool
    owner: str
    declared: bool = True
    source: str = ""  # who said so, when it isn't pqshift.toml


@dataclass(frozen=True)
class Policy:
    encryption: str = "ML-KEM-768"
    signatures: str = "ML-DSA-65"
    quantum_year: int = 2035
    migration_years: int = 2
    require_signed_approval: bool = False


@dataclass(frozen=True)
class Milestones:
    priority_deadline: date = date(2028, 12, 31)
    final_deadline: date = date(2029, 12, 31)


@dataclass(frozen=True)
class Project:
    root: Path
    source: tuple[str, ...]
    test_command: tuple[str, ...]
    policy: Policy
    assets: dict[str, Asset]
    name: str = ""
    state: Path | None = None
    run_tests: bool = False  # off until a person agrees to run this project's code
    guesses: dict[str, Asset] = field(default_factory=dict)
    milestones: Milestones = field(default_factory=Milestones)

    @property
    def state_dir(self) -> Path:
        return self.state or self.root / ".pqshift"

    def with_tests(self, run: bool) -> "Project":
        return replace(self, run_tests=run)

    def asset(self, path: str) -> Asset:
        """Return what a file protects: from pqshift.toml, else a guess, else the most sensitive kind."""
        return self.assets.get(path) or self.guesses.get(path) or Asset(
            path=path,
            data="Not described yet",
            sensitivity="restricted",
            protect_years=10,
            exposure="external",
            stored=True,
            owner="Unassigned",
            declared=False,
        )


def _one_of(value, allowed, where: str):
    if value not in allowed:
        raise ConfigError(f"{where} is {value!r}. Use one of: {', '.join(allowed)}.")
    return value


def _iso_date(value, where: str) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise ConfigError(f"{where} must be an ISO date (YYYY-MM-DD).")


_TOP_KEYS = {"project", "policy", "milestones", "asset"}
_PROJECT_KEYS = {"name", "source", "test_command"}
_ASSET_KEYS = {"path", "data", "sensitivity", "protect_years", "exposure", "stored", "owner"}


def _asset(entry: dict) -> Asset:
    path = entry.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ConfigError("Each [[asset]] must have a path.")
    unknown = set(entry) - _ASSET_KEYS
    if unknown:
        raise ConfigError(f"[[asset]] for {path} has an unknown setting: {', '.join(sorted(unknown))}.")
    data = entry.get("data", path)
    if not isinstance(data, str):
        raise ConfigError(f"data for {path} must be text.")
    owner = entry.get("owner", "Unassigned")
    if not isinstance(owner, str):
        raise ConfigError(f"owner for {path} must be text.")
    years = entry.get("protect_years")
    if type(years) is not int or years < 0:
        raise ConfigError(f"protect_years for {path} must be a whole number, 0 or more.")
    if type(entry.get("stored", True)) is not bool:
        raise ConfigError(f"stored for {path} must be true or false.")
    return Asset(
        path=path,
        data=data,
        sensitivity=_one_of(entry.get("sensitivity"), SENSITIVITIES, f"sensitivity for {path}"),
        protect_years=years,
        exposure=_one_of(entry.get("exposure"), EXPOSURES, f"exposure for {path}"),
        stored=entry.get("stored", True),
        owner=owner,
    )


def load(root: Path | str, name: str = "", state: Path | None = None, run_tests: bool = False) -> Project:
    root = Path(root).resolve()
    if not root.is_dir():
        raise ConfigError(f"There is no folder {root}.")
    if state is None:
        env_state = os.environ.get("PQSHIFT_STATE_DIR", "").strip()
        if env_state:
            key = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:16]
            state = Path(env_state) / key
        elif not os.access(root, os.W_OK):
            pq_home = Path(os.environ.get("PQSHIFT_HOME") or Path.home() / ".pqshift")
            key = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:16]
            state = pq_home / "state" / key
    path = root / "pqshift.toml"
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not a UTF-8 text file.") from None
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path} is not a correct TOML file: {error}") from None

    unknown_top = set(raw) - _TOP_KEYS
    if unknown_top:
        raise ConfigError(f"pqshift.toml has an unknown section: {', '.join(sorted(unknown_top))}.")

    project = raw.get("project", {})
    if not isinstance(project, dict):
        raise ConfigError("[project] must be a table.")
    unknown_project = set(project) - _PROJECT_KEYS
    if unknown_project:
        raise ConfigError(f"[project] has an unknown setting: {', '.join(sorted(unknown_project))}.")
    if "name" in project and not isinstance(project["name"], str):
        raise ConfigError("[project] name must be text.")
    for key in ("source", "test_command"):
        value = project.get(key, [])
        if not isinstance(value, list) or not all(isinstance(part, str) for part in value):
            raise ConfigError(f"[project] {key} must be a list of text values.")
    normalized_source = []
    for folder in project.get("source") or ["."]:
        resolved = (root / folder).resolve()
        if not resolved.is_relative_to(root):
            raise ConfigError(f"The source folder {folder} is outside the project.")
        rel = resolved.relative_to(root).as_posix()
        if rel not in normalized_source:
            normalized_source.append(rel)
    source = tuple(normalized_source or ["."])
    raw_policy = raw.get("policy", {})
    if not isinstance(raw_policy, dict):
        raise ConfigError("[policy] must be a table.")
    try:
        policy = Policy(**raw_policy)
    except TypeError as error:
        raise ConfigError(f"[policy] has an unknown setting: {error}") from None
    _one_of(policy.encryption, ENCRYPTION, "policy.encryption")
    _one_of(policy.signatures, SIGNATURES, "policy.signatures")
    if type(policy.quantum_year) is not int or policy.quantum_year < 2000:
        raise ConfigError("policy.quantum_year must be a valid year.")
    if type(policy.migration_years) is not int or policy.migration_years < 0:
        raise ConfigError("policy.migration_years must be a whole number, 0 or more.")
    if type(policy.require_signed_approval) is not bool:
        raise ConfigError("policy.require_signed_approval must be true or false.")
    raw_milestones = raw.get("milestones", {})
    if not isinstance(raw_milestones, dict):
        raise ConfigError("[milestones] must be a table.")
    unknown_milestones = set(raw_milestones) - {"priority_deadline", "final_deadline"}
    if unknown_milestones:
        raise ConfigError(f"[milestones] has an unknown setting: {', '.join(sorted(unknown_milestones))}.")
    milestones = Milestones(
        priority_deadline=_iso_date(
            raw_milestones.get("priority_deadline", Milestones.priority_deadline),
            "milestones.priority_deadline",
        ),
        final_deadline=_iso_date(
            raw_milestones.get("final_deadline", Milestones.final_deadline),
            "milestones.final_deadline",
        ),
    )
    if milestones.priority_deadline > milestones.final_deadline:
        raise ConfigError("milestones.priority_deadline must not be after milestones.final_deadline.")
    raw_assets = raw.get("asset", [])
    if not isinstance(raw_assets, list) or not all(isinstance(entry, dict) for entry in raw_assets):
        raise ConfigError("[[asset]] entries must be tables.")
    assets = [_asset(entry) for entry in raw_assets]
    return Project(
        root=root,
        source=source,
        test_command=tuple(project.get("test_command", [])),
        policy=policy,
        assets={asset.path: asset for asset in assets},
        name=name or root.name,
        state=state,
        run_tests=run_tests,
        milestones=milestones,
    )
