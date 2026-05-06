"""Unit tests for repo_auditor.models.

Verifies that all dataclasses instantiate correctly, serialize to
the expected dictionary shapes, and that computed properties (severity
from score, summary counts, etc.) behave correctly.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from repo_auditor.models import (
    AuditReport,
    RiskCategory,
    RiskScore,
    RepoInfo,
    ScanSignal,
    ScoredRepo,
    Severity,
    SeveritySummary,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_repo(
    name: str = "test-repo",
    full_name: str = "my-org/test-repo",
    is_private: bool = False,
) -> RepoInfo:
    return RepoInfo(
        name=name,
        full_name=full_name,
        url=f"https://github.com/{full_name}",
        description="A test repository",
        default_branch="main",
        stars=5,
        forks=1,
        language="Python",
        is_private=is_private,
        size_kb=128,
        topics=["test"],
        created_at=datetime(2023, 1, 1, tzinfo=timezone.utc),
        updated_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
    )


def _make_signal(
    rule_id: str = "aws_credentials",
    category: RiskCategory = RiskCategory.SECRETS,
    weight: float = 20.0,
    matched_path: str = ".env",
    description: str = "AWS credentials found",
) -> ScanSignal:
    return ScanSignal(
        rule_id=rule_id,
        category=category,
        weight=weight,
        matched_path=matched_path,
        description=description,
    )


def _make_risk_score(
    total: float = 30.0,
    severity: Severity = Severity.MEDIUM,
) -> RiskScore:
    signal = _make_signal()
    return RiskScore(
        total=total,
        severity=severity,
        category_scores={RiskCategory.SECRETS: total},
        signals=[signal],
        recommendations=["Make this repository private."],
        top_signal_description="AWS credentials found",
    )


def _make_scored_repo(total: float = 30.0) -> ScoredRepo:
    severity = Severity.from_score(total)
    return ScoredRepo(
        repo=_make_repo(),
        score=_make_risk_score(total=total, severity=severity),
    )


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


class TestSeverity:
    """Tests for the Severity enum."""

    @pytest.mark.parametrize(
        "score, expected",
        [
            (0, Severity.LOW),
            (24, Severity.LOW),
            (24.9, Severity.LOW),
            (25, Severity.MEDIUM),
            (49, Severity.MEDIUM),
            (49.9, Severity.MEDIUM),
            (50, Severity.HIGH),
            (74, Severity.HIGH),
            (74.9, Severity.HIGH),
            (75, Severity.CRITICAL),
            (100, Severity.CRITICAL),
        ],
    )
    def test_from_score_thresholds(self, score: float, expected: Severity) -> None:
        assert Severity.from_score(score) == expected

    def test_from_score_invalid_below_zero(self) -> None:
        with pytest.raises(ValueError, match="between 0 and 100"):
            Severity.from_score(-1)

    def test_from_score_invalid_above_hundred(self) -> None:
        with pytest.raises(ValueError, match="between 0 and 100"):
            Severity.from_score(101)

    def test_values_are_lowercase_strings(self) -> None:
        assert Severity.LOW.value == "low"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.HIGH.value == "high"
        assert Severity.CRITICAL.value == "critical"

    def test_ordering_less_than(self) -> None:
        assert Severity.LOW < Severity.MEDIUM
        assert Severity.MEDIUM < Severity.HIGH
        assert Severity.HIGH < Severity.CRITICAL

    def test_ordering_greater_than(self) -> None:
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.MEDIUM > Severity.LOW

    def test_ordering_equal(self) -> None:
        assert Severity.LOW <= Severity.LOW
        assert Severity.CRITICAL >= Severity.CRITICAL

    def test_ordering_not_equal(self) -> None:
        assert not (Severity.HIGH < Severity.MEDIUM)

    def test_order_property_values(self) -> None:
        assert Severity.LOW.order == 0
        assert Severity.MEDIUM.order == 1
        assert Severity.HIGH.order == 2
        assert Severity.CRITICAL.order == 3


# ---------------------------------------------------------------------------
# RiskCategory
# ---------------------------------------------------------------------------


class TestRiskCategory:
    """Tests for the RiskCategory enum."""

    def test_all_categories_defined(self) -> None:
        cats = {c.value for c in RiskCategory}
        assert cats == {"secrets", "infrastructure", "documentation", "dependencies", "cicd"}

    def test_string_value_equality(self) -> None:
        assert RiskCategory.SECRETS == "secrets"
        assert RiskCategory.CICD == "cicd"


# ---------------------------------------------------------------------------
# RepoInfo
# ---------------------------------------------------------------------------


class TestRepoInfo:
    """Tests for the RepoInfo dataclass."""

    def test_instantiation(self) -> None:
        repo = _make_repo()
        assert repo.name == "test-repo"
        assert repo.full_name == "my-org/test-repo"
        assert repo.is_private is False
        assert repo.size_kb == 128

    def test_default_topics_empty_list(self) -> None:
        repo = RepoInfo(
            name="r",
            full_name="o/r",
            url="https://github.com/o/r",
            description="",
            default_branch="main",
            stars=0,
            forks=0,
            language=None,
            is_private=False,
            size_kb=0,
        )
        assert repo.topics == []
        assert repo.created_at is None
        assert repo.updated_at is None

    def test_to_dict_keys(self) -> None:
        repo = _make_repo()
        d = repo.to_dict()
        expected_keys = {
            "name", "full_name", "url", "description", "default_branch",
            "stars", "forks", "language", "is_private", "size_kb",
            "topics", "created_at", "updated_at",
        }
        assert set(d.keys()) == expected_keys

    def test_to_dict_datetime_iso_format(self) -> None:
        repo = _make_repo()
        d = repo.to_dict()
        assert d["created_at"] == "2023-01-01T00:00:00+00:00"
        assert d["updated_at"] == "2024-01-01T00:00:00+00:00"

    def test_to_dict_none_datetime(self) -> None:
        repo = RepoInfo(
            name="r",
            full_name="o/r",
            url="https://github.com/o/r",
            description="",
            default_branch="main",
            stars=0,
            forks=0,
            language=None,
            is_private=False,
            size_kb=0,
        )
        d = repo.to_dict()
        assert d["created_at"] is None
        assert d["updated_at"] is None


# ---------------------------------------------------------------------------
# ScanSignal
# ---------------------------------------------------------------------------


class TestScanSignal:
    """Tests for the ScanSignal dataclass."""

    def test_instantiation_minimal(self) -> None:
        sig = _make_signal()
        assert sig.rule_id == "aws_credentials"
        assert sig.category == RiskCategory.SECRETS
        assert sig.weight == 20.0
        assert sig.matched_content is None
        assert sig.line_number is None

    def test_instantiation_with_content(self) -> None:
        sig = ScanSignal(
            rule_id="private_key",
            category=RiskCategory.SECRETS,
            weight=25.0,
            matched_path="keys/id_rsa",
            description="Private key file",
            matched_content="-----BEGIN RSA PRIVATE KEY-----",
            line_number=1,
        )
        assert sig.matched_content == "-----BEGIN RSA PRIVATE KEY-----"
        assert sig.line_number == 1

    def test_to_dict_keys(self) -> None:
        sig = _make_signal()
        d = sig.to_dict()
        expected_keys = {
            "rule_id", "category", "weight", "matched_path",
            "description", "matched_content", "line_number",
        }
        assert set(d.keys()) == expected_keys

    def test_to_dict_category_is_string(self) -> None:
        sig = _make_signal(category=RiskCategory.INFRASTRUCTURE)
        d = sig.to_dict()
        assert d["category"] == "infrastructure"
        assert isinstance(d["category"], str)


# ---------------------------------------------------------------------------
# RiskScore
# ---------------------------------------------------------------------------


class TestRiskScore:
    """Tests for the RiskScore dataclass."""

    def test_instantiation(self) -> None:
        score = _make_risk_score(total=60.0, severity=Severity.HIGH)
        assert score.total == 60.0
        assert score.severity == Severity.HIGH
        assert len(score.signals) == 1

    def test_default_empty_collections(self) -> None:
        score = RiskScore(total=0.0, severity=Severity.LOW)
        assert score.category_scores == {}
        assert score.signals == []
        assert score.recommendations == []
        assert score.top_signal_description == ""

    def test_to_dict_total_rounded(self) -> None:
        score = RiskScore(
            total=33.3333,
            severity=Severity.MEDIUM,
            category_scores={RiskCategory.SECRETS: 33.3333},
        )
        d = score.to_dict()
        assert d["total"] == 33.33
        assert d["category_scores"]["secrets"] == 33.33

    def test_to_dict_severity_is_string(self) -> None:
        score = _make_risk_score(total=80.0, severity=Severity.CRITICAL)
        d = score.to_dict()
        assert d["severity"] == "critical"
        assert isinstance(d["severity"], str)

    def test_to_dict_signals_serialized(self) -> None:
        score = _make_risk_score()
        d = score.to_dict()
        assert isinstance(d["signals"], list)
        assert len(d["signals"]) == 1
        assert d["signals"][0]["rule_id"] == "aws_credentials"


# ---------------------------------------------------------------------------
# ScoredRepo
# ---------------------------------------------------------------------------


class TestScoredRepo:
    """Tests for the ScoredRepo dataclass."""

    def test_convenience_properties(self) -> None:
        sr = _make_scored_repo(total=30.0)
        assert sr.name == "test-repo"
        assert sr.full_name == "my-org/test-repo"
        assert sr.severity == Severity.MEDIUM
        assert sr.total_score == 30.0

    def test_to_dict_flat_structure(self) -> None:
        sr = _make_scored_repo(total=80.0)
        d = sr.to_dict()
        assert d["name"] == "test-repo"
        assert d["score"] == 80.0
        assert d["severity"] == "critical"
        assert "signals" in d
        assert "recommendations" in d

    def test_to_dict_contains_repo_fields(self) -> None:
        sr = _make_scored_repo()
        d = sr.to_dict()
        assert d["url"] == "https://github.com/my-org/test-repo"
        assert d["stars"] == 5
        assert d["language"] == "Python"


# ---------------------------------------------------------------------------
# SeveritySummary
# ---------------------------------------------------------------------------


class TestSeveritySummary:
    """Tests for the SeveritySummary dataclass."""

    def test_defaults_zero(self) -> None:
        s = SeveritySummary()
        assert s.critical == 0
        assert s.high == 0
        assert s.medium == 0
        assert s.low == 0

    def test_from_scored_repos_counts(self) -> None:
        repos = [
            _make_scored_repo(total=80.0),   # critical
            _make_scored_repo(total=60.0),   # high
            _make_scored_repo(total=60.0),   # high
            _make_scored_repo(total=30.0),   # medium
            _make_scored_repo(total=10.0),   # low
        ]
        summary = SeveritySummary.from_scored_repos(repos)
        assert summary.critical == 1
        assert summary.high == 2
        assert summary.medium == 1
        assert summary.low == 1

    def test_from_scored_repos_empty(self) -> None:
        summary = SeveritySummary.from_scored_repos([])
        assert summary.critical == 0
        assert summary.high == 0
        assert summary.medium == 0
        assert summary.low == 0

    def test_to_dict(self) -> None:
        s = SeveritySummary(critical=2, high=3, medium=4, low=5)
        d = s.to_dict()
        assert d == {"critical": 2, "high": 3, "medium": 4, "low": 5}


# ---------------------------------------------------------------------------
# AuditReport
# ---------------------------------------------------------------------------


class TestAuditReport:
    """Tests for the AuditReport dataclass."""

    def test_create_sorts_by_score_descending(self) -> None:
        repos = [
            _make_scored_repo(total=10.0),
            _make_scored_repo(total=80.0),
            _make_scored_repo(total=45.0),
        ]
        report = AuditReport.create(
            organization="my-org",
            repositories=repos,
        )
        scores = [r.total_score for r in report.repositories]
        assert scores == sorted(scores, reverse=True)

    def test_create_sets_total_repos_scanned(self) -> None:
        repos = [_make_scored_repo() for _ in range(5)]
        report = AuditReport.create(organization="my-org", repositories=repos)
        assert report.total_repos_scanned == 5

    def test_create_generated_at_is_utc(self) -> None:
        report = AuditReport.create(organization="my-org", repositories=[])
        assert report.generated_at.tzinfo is not None
        assert report.generated_at.tzinfo == timezone.utc

    def test_has_critical_true(self) -> None:
        repos = [_make_scored_repo(total=80.0)]  # critical
        report = AuditReport.create(organization="my-org", repositories=repos)
        assert report.has_critical is True

    def test_has_critical_false(self) -> None:
        repos = [_make_scored_repo(total=30.0)]  # medium
        report = AuditReport.create(organization="my-org", repositories=repos)
        assert report.has_critical is False

    def test_has_critical_empty(self) -> None:
        report = AuditReport.create(organization="my-org", repositories=[])
        assert report.has_critical is False

    def test_to_dict_keys(self) -> None:
        report = AuditReport.create(
            organization="my-org",
            repositories=[_make_scored_repo()],
            repos_skipped=2,
            scan_duration_seconds=12.5,
        )
        d = report.to_dict()
        expected_keys = {
            "generated_at",
            "organization",
            "total_repos_scanned",
            "repos_skipped",
            "scan_duration_seconds",
            "summary",
            "repositories",
        }
        assert set(d.keys()) == expected_keys

    def test_to_dict_duration_rounded(self) -> None:
        report = AuditReport.create(
            organization="my-org",
            repositories=[],
            scan_duration_seconds=12.3456,
        )
        d = report.to_dict()
        assert d["scan_duration_seconds"] == 12.35

    def test_to_dict_duration_none(self) -> None:
        report = AuditReport.create(organization="my-org", repositories=[])
        d = report.to_dict()
        assert d["scan_duration_seconds"] is None

    def test_to_dict_organization(self) -> None:
        report = AuditReport.create(organization="acme-corp", repositories=[])
        d = report.to_dict()
        assert d["organization"] == "acme-corp"

    def test_repos_skipped_default_zero(self) -> None:
        report = AuditReport.create(organization="my-org", repositories=[])
        assert report.repos_skipped == 0

    def test_summary_populated_from_repos(self) -> None:
        repos = [
            _make_scored_repo(total=80.0),  # critical
            _make_scored_repo(total=10.0),  # low
        ]
        report = AuditReport.create(organization="my-org", repositories=repos)
        assert report.summary.critical == 1
        assert report.summary.low == 1
