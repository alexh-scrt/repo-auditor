"""Core data models for the repo_auditor pipeline.

This module defines the shared dataclasses used throughout the scanning,
scoring, and reporting pipeline:

- ``RepoInfo``: Metadata about a GitHub repository.
- ``ScanSignal``: A single matched detection signal from a repository scan.
- ``RiskScore``: Weighted risk score with category breakdowns and severity.
- ``AuditReport``: Top-level container for a full organization audit run.

All classes use Python dataclasses with full type annotations and provide
convenience methods for serialization.

Example usage::

    from repo_auditor.models import RepoInfo, ScanSignal, RiskScore, AuditReport
    from datetime import datetime, timezone

    repo = RepoInfo(
        name="my-repo",
        full_name="my-org/my-repo",
        url="https://github.com/my-org/my-repo",
        description="Example repository",
        default_branch="main",
        stars=10,
        forks=2,
        language="Python",
        is_private=False,
        size_kb=512,
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels for repository risk scores.

    Levels are ordered from least to most severe and map to numeric
    score ranges as follows:

    - ``LOW``: 0–24
    - ``MEDIUM``: 25–49
    - ``HIGH``: 50–74
    - ``CRITICAL``: 75–100
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        """Derive a severity level from a numeric risk score.

        Args:
            score: A numeric risk score in the range 0–100.

        Returns:
            The corresponding :class:`Severity` enum member.

        Raises:
            ValueError: If ``score`` is outside the range 0–100.
        """
        if not (0 <= score <= 100):
            raise ValueError(
                f"Score must be between 0 and 100, got {score!r}"
            )
        if score < 25:
            return cls.LOW
        if score < 50:
            return cls.MEDIUM
        if score < 75:
            return cls.HIGH
        return cls.CRITICAL

    @property
    def order(self) -> int:
        """Return a numeric ordering value for comparison.

        Higher values represent greater severity.

        Returns:
            An integer in the range 0–3.
        """
        _order = {
            Severity.LOW: 0,
            Severity.MEDIUM: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }
        return _order[self]

    def __lt__(self, other: "Severity") -> bool:  # type: ignore[override]
        """Compare severity levels by ordering value."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.order < other.order

    def __le__(self, other: "Severity") -> bool:  # type: ignore[override]
        """Compare severity levels by ordering value."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.order <= other.order

    def __gt__(self, other: "Severity") -> bool:  # type: ignore[override]
        """Compare severity levels by ordering value."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.order > other.order

    def __ge__(self, other: "Severity") -> bool:  # type: ignore[override]
        """Compare severity levels by ordering value."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.order >= other.order


class RiskCategory(str, Enum):
    """Categories of risk signals detected during a repository scan."""

    SECRETS = "secrets"
    """API keys, tokens, private keys, credentials, .env files."""

    INFRASTRUCTURE = "infrastructure"
    """Terraform, Ansible, Dockerfiles, Kubernetes manifests."""

    DOCUMENTATION = "documentation"
    """Architecture docs, runbooks, internal wikis, meeting notes."""

    DEPENDENCIES = "dependencies"
    """package.json, requirements.txt, go.mod with internal references."""

    CICD = "cicd"
    """GitHub Actions workflows, Jenkinsfiles, CircleCI configs."""


@dataclass
class RepoInfo:
    """Metadata about a GitHub repository.

    Attributes:
        name: Short repository name (without the org prefix).
        full_name: Full repository name in ``org/repo`` format.
        url: HTTPS URL to the repository on GitHub.
        description: Repository description as set on GitHub, or an empty
            string if not set.
        default_branch: Name of the default branch (e.g. ``main``).
        stars: Number of stargazers.
        forks: Number of forks.
        language: Primary programming language detected by GitHub, or
            ``None`` if unknown.
        is_private: Whether the repository is private. Always ``False``
            for repositories returned by the public-org scan path.
        size_kb: Repository size in kilobytes as reported by the GitHub
            API.
        topics: List of topic tags associated with the repository.
        created_at: Timestamp when the repository was created, or ``None``
            if not available.
        updated_at: Timestamp of the most recent push, or ``None`` if not
            available.
    """

    name: str
    full_name: str
    url: str
    description: str
    default_branch: str
    stars: int
    forks: int
    language: str | None
    is_private: bool
    size_kb: int
    topics: list[str] = field(default_factory=list)
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the instance to a JSON-compatible dictionary.

        Returns:
            A dictionary with all fields converted to JSON-safe types.
        """
        return {
            "name": self.name,
            "full_name": self.full_name,
            "url": self.url,
            "description": self.description,
            "default_branch": self.default_branch,
            "stars": self.stars,
            "forks": self.forks,
            "language": self.language,
            "is_private": self.is_private,
            "size_kb": self.size_kb,
            "topics": self.topics,
            "created_at": (
                self.created_at.isoformat() if self.created_at else None
            ),
            "updated_at": (
                self.updated_at.isoformat() if self.updated_at else None
            ),
        }


@dataclass
class ScanSignal:
    """A single detection signal matched during a repository scan.

    Each signal corresponds to one rule match — a suspicious filename,
    a path matching a high-risk prefix, or a content snippet matching a
    regex pattern.

    Attributes:
        rule_id: Unique identifier for the detection rule that produced
            this signal (e.g. ``"aws_credentials"`` or
            ``"terraform_state"``).
        category: The :class:`RiskCategory` this signal belongs to.
        weight: The risk weight contributed by this signal. Weights from
            all signals are summed and clamped to 0–100 to form the
            repository score.
        matched_path: The repository-relative file path where the signal
            was matched (e.g. ``".env"`` or
            ``"terraform/prod.tfstate"``).
        description: Human-readable explanation of why this signal is
            risky.
        matched_content: Optional snippet of file content that triggered
            a content-based rule. May be ``None`` for path/filename-only
            rules.
        line_number: Line number within the file where the match occurred,
            or ``None`` if not applicable.
    """

    rule_id: str
    category: RiskCategory
    weight: float
    matched_path: str
    description: str
    matched_content: str | None = None
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the instance to a JSON-compatible dictionary.

        Returns:
            A dictionary with all fields converted to JSON-safe types.
        """
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "weight": self.weight,
            "matched_path": self.matched_path,
            "description": self.description,
            "matched_content": self.matched_content,
            "line_number": self.line_number,
        }


@dataclass
class RiskScore:
    """Weighted risk score for a single repository.

    Produced by the scorer module after applying all detection rules to
    the signals collected by the scanner.

    Attributes:
        total: Overall numeric risk score in the range 0–100.
        severity: Severity label derived from ``total``.
        category_scores: Mapping from each :class:`RiskCategory` to its
            numeric sub-score (also 0–100).
        signals: Ordered list of :class:`ScanSignal` instances that
            contributed to this score, sorted descending by weight.
        recommendations: List of human-readable action items for the
            repository owner.
        top_signal_description: Short description of the highest-weight
            signal, used for summary table display. May be an empty
            string if no signals matched.
    """

    total: float
    severity: Severity
    category_scores: dict[RiskCategory, float] = field(default_factory=dict)
    signals: list[ScanSignal] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    top_signal_description: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the instance to a JSON-compatible dictionary.

        Returns:
            A dictionary with all fields converted to JSON-safe types.
        """
        return {
            "total": round(self.total, 2),
            "severity": self.severity.value,
            "category_scores": {
                cat.value: round(score, 2)
                for cat, score in self.category_scores.items()
            },
            "signals": [sig.to_dict() for sig in self.signals],
            "recommendations": self.recommendations,
            "top_signal_description": self.top_signal_description,
        }


@dataclass
class ScoredRepo:
    """A repository paired with its computed risk score.

    This is the primary object passed between the scorer and reporter
    modules.

    Attributes:
        repo: Metadata about the scanned repository.
        score: The computed :class:`RiskScore` for this repository.
    """

    repo: RepoInfo
    score: RiskScore

    @property
    def name(self) -> str:
        """Convenience accessor for the repository name."""
        return self.repo.name

    @property
    def full_name(self) -> str:
        """Convenience accessor for the full repository name."""
        return self.repo.full_name

    @property
    def severity(self) -> Severity:
        """Convenience accessor for the overall severity."""
        return self.score.severity

    @property
    def total_score(self) -> float:
        """Convenience accessor for the numeric total score."""
        return self.score.total

    def to_dict(self) -> dict[str, Any]:
        """Serialize the instance to a JSON-compatible dictionary.

        Returns:
            A combined dictionary with ``repo`` and ``score`` sub-keys
            flattened for report output.
        """
        return {
            "name": self.repo.name,
            "full_name": self.repo.full_name,
            "url": self.repo.url,
            "description": self.repo.description,
            "stars": self.repo.stars,
            "forks": self.repo.forks,
            "language": self.repo.language,
            "size_kb": self.repo.size_kb,
            "topics": self.repo.topics,
            "created_at": (
                self.repo.created_at.isoformat()
                if self.repo.created_at
                else None
            ),
            "updated_at": (
                self.repo.updated_at.isoformat()
                if self.repo.updated_at
                else None
            ),
            "score": round(self.score.total, 2),
            "severity": self.score.severity.value,
            "category_scores": {
                cat.value: round(s, 2)
                for cat, s in self.score.category_scores.items()
            },
            "signals": [sig.to_dict() for sig in self.score.signals],
            "recommendations": self.score.recommendations,
            "top_signal_description": self.score.top_signal_description,
        }


@dataclass
class SeveritySummary:
    """Count of repositories at each severity level.

    Attributes:
        critical: Number of repositories with ``CRITICAL`` severity.
        high: Number of repositories with ``HIGH`` severity.
        medium: Number of repositories with ``MEDIUM`` severity.
        low: Number of repositories with ``LOW`` severity.
    """

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

    @classmethod
    def from_scored_repos(cls, repos: list[ScoredRepo]) -> "SeveritySummary":
        """Build a summary by counting severity levels in a list of results.

        Args:
            repos: Scored repository results to summarise.

        Returns:
            A populated :class:`SeveritySummary` instance.
        """
        summary = cls()
        for scored in repos:
            match scored.severity:
                case Severity.CRITICAL:
                    summary.critical += 1
                case Severity.HIGH:
                    summary.high += 1
                case Severity.MEDIUM:
                    summary.medium += 1
                case Severity.LOW:
                    summary.low += 1
        return summary

    def to_dict(self) -> dict[str, int]:
        """Serialize to a JSON-compatible dictionary.

        Returns:
            A dictionary with severity labels as keys and counts as values.
        """
        return {
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
        }


@dataclass
class AuditReport:
    """Top-level container for a full organization audit run.

    This object is the final output of the scan-score pipeline and is
    passed to the reporter module to generate JSON and HTML output.

    Attributes:
        organization: The GitHub organization name that was scanned.
        generated_at: UTC timestamp when the report was produced.
        total_repos_scanned: Total number of repositories that were
            successfully scanned.
        repos_skipped: Number of repositories skipped due to errors or
            size limits.
        summary: Severity-level counts across all scanned repositories.
        repositories: Ordered list of :class:`ScoredRepo` results,
            sorted descending by total score.
        scan_duration_seconds: Wall-clock time for the full scan in
            seconds, or ``None`` if not measured.
    """

    organization: str
    generated_at: datetime
    total_repos_scanned: int
    repos_skipped: int
    summary: SeveritySummary
    repositories: list[ScoredRepo] = field(default_factory=list)
    scan_duration_seconds: float | None = None

    @classmethod
    def create(
        cls,
        organization: str,
        repositories: list[ScoredRepo],
        repos_skipped: int = 0,
        scan_duration_seconds: float | None = None,
    ) -> "AuditReport":
        """Construct an :class:`AuditReport` from a list of scored repos.

        Repositories are sorted descending by total score. The severity
        summary and generated timestamp are computed automatically.

        Args:
            organization: GitHub organization name.
            repositories: List of :class:`ScoredRepo` instances.
            repos_skipped: Count of repos not successfully scanned.
            scan_duration_seconds: Optional elapsed scan time.

        Returns:
            A fully populated :class:`AuditReport`.
        """
        sorted_repos = sorted(
            repositories,
            key=lambda r: r.total_score,
            reverse=True,
        )
        return cls(
            organization=organization,
            generated_at=datetime.now(tz=timezone.utc),
            total_repos_scanned=len(repositories),
            repos_skipped=repos_skipped,
            summary=SeveritySummary.from_scored_repos(repositories),
            repositories=sorted_repos,
            scan_duration_seconds=scan_duration_seconds,
        )

    @property
    def has_critical(self) -> bool:
        """Return ``True`` if any repository is rated ``CRITICAL``."""
        return self.summary.critical > 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full audit report to a JSON-compatible dictionary.

        Returns:
            A dictionary suitable for direct serialization with
            ``json.dumps``.
        """
        return {
            "generated_at": self.generated_at.isoformat(),
            "organization": self.organization,
            "total_repos_scanned": self.total_repos_scanned,
            "repos_skipped": self.repos_skipped,
            "scan_duration_seconds": (
                round(self.scan_duration_seconds, 2)
                if self.scan_duration_seconds is not None
                else None
            ),
            "summary": self.summary.to_dict(),
            "repositories": [r.to_dict() for r in self.repositories],
        }
