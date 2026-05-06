# repo_auditor

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**repo_auditor** is a CLI security tool that scans a GitHub organization's public repositories and assigns each one a risk score based on the presence of sensitive content — including secrets, credentials, infrastructure-as-code, internal documentation, and common misconfiguration patterns.

It integrates directly with the GitHub API to fetch file trees and sample content, runs a configurable set of risk heuristics, and generates human-readable HTML and JSON reports recommending which repositories should be made private.

---

## Features

- **30+ detection rules** across five risk categories:
  - Secrets & credentials (API keys, tokens, private keys)
  - Infrastructure-as-code (Terraform, Ansible, Dockerfiles)
  - Internal documentation (wikis, runbooks, architecture docs)
  - Dependency manifests (internal package names, private registries)
  - CI/CD pipeline configurations
- **Weighted numeric risk score** (0–100) per repository with severity labels: `Low`, `Medium`, `High`, `Critical`
- **Per-category breakdown** with top contributing signals
- **HTML report** with sortable risk table, severity badges, and actionable recommendations
- **JSON report** for machine-readable pipeline integration
- **CI/CD friendly**: exits non-zero when any `Critical`-severity repository is found
- **Rate-limit aware**: respects GitHub API rate limits with automatic backoff

---

## Installation

### From source

```bash
git clone https://github.com/example/repo_auditor.git
cd repo_auditor
pip install -e .
```

### With dev dependencies

```bash
pip install -e ".[dev]"
```

---

## Quick Start

### Basic scan

```bash
export GITHUB_TOKEN="ghp_your_token_here"
export ORG_NAME="your-github-org"

repo-auditor --org "$ORG_NAME" --token "$GITHUB_TOKEN"
```

### Specify output formats

```bash
repo-auditor \
  --org my-org \
  --token ghp_xxx \
  --output-json report.json \
  --output-html report.html
```

### Limit number of repositories scanned

```bash
repo-auditor --org my-org --token ghp_xxx --max-repos 50
```

### Filter by minimum severity

```bash
# Only show Medium and above in console output
repo-auditor --org my-org --token ghp_xxx --min-severity medium
```

---

## Configuration

### Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `GITHUB_TOKEN` | GitHub personal access token with `read:org` and `public_repo` scopes | Yes |
| `ORG_NAME` | GitHub organization name to scan | Yes (or use `--org`) |

### CLI Flags

| Flag | Description | Default |
|------|-------------|----------|
| `--org` | GitHub organization name | `$ORG_NAME` env var |
| `--token` | GitHub API token | `$GITHUB_TOKEN` env var |
| `--output-json` | Path for JSON report output | `audit_report.json` |
| `--output-html` | Path for HTML report output | `audit_report.html` |
| `--max-repos` | Maximum number of repos to scan | No limit |
| `--min-severity` | Minimum severity to include in report (`low`/`medium`/`high`/`critical`) | `low` |
| `--no-html` | Skip HTML report generation | `False` |
| `--no-json` | Skip JSON report generation | `False` |
| `--quiet` | Suppress console progress output | `False` |

---

## Risk Scoring

Each repository receives a score from **0 to 100** based on matched detection rules:

| Score Range | Severity | Recommendation |
|-------------|----------|----------------|
| 0–24 | 🟢 Low | Monitor, no immediate action |
| 25–49 | 🟡 Medium | Review flagged files, consider making private |
| 50–74 | 🟠 High | Make private, rotate any exposed secrets |
| 75–100 | 🔴 Critical | **Immediate action required** — make private and rotate secrets |

### Risk Categories

1. **Secrets & Credentials** — API keys, tokens, private keys, `.env` files, AWS credentials
2. **Infrastructure Code** — Terraform configs, Ansible playbooks, Dockerfiles, Kubernetes manifests
3. **Internal Documentation** — Architecture docs, runbooks, internal wikis, meeting notes
4. **Dependency Manifests** — `package.json`, `requirements.txt`, `go.mod` with internal registry references
5. **CI/CD Pipelines** — GitHub Actions workflows, Jenkins files, CircleCI configs with secrets

---

## CI/CD Integration

### GitHub Actions

Create `.github/workflows/security-audit.yml`:

```yaml
name: Repository Security Audit

on:
  schedule:
    # Run every Monday at 9am UTC
    - cron: '0 9 * * 1'
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install repo_auditor
        run: pip install repo-auditor

      - name: Run security audit
        env:
          GITHUB_TOKEN: ${{ secrets.AUDIT_GITHUB_TOKEN }}
          ORG_NAME: ${{ github.repository_owner }}
        run: |
          repo-auditor \
            --org "$ORG_NAME" \
            --token "$GITHUB_TOKEN" \
            --output-json audit_report.json \
            --output-html audit_report.html
        # Exit code 1 if any Critical repos found — blocks the pipeline

      - name: Upload audit reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-audit-reports
          path: |
            audit_report.json
            audit_report.html
          retention-days: 30
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no Critical-severity repositories found |
| `1` | One or more Critical-severity repositories were found |
| `2` | Scan failed due to configuration or API error |

---

## Output Examples

### Console Output

```
╭─────────────────────────────────────────────────╮
│         repo_auditor v0.1.0 — Security Audit    │
╰─────────────────────────────────────────────────╯

Scanning organization: my-org
Found 42 public repositories

 Scanning repositories ━━━━━━━━━━━━━━━━━━━━━━━ 42/42

┌─────────────────────────┬───────┬──────────┬──────────────────────────┐
│ Repository              │ Score │ Severity │ Top Signal               │
├─────────────────────────┼───────┼──────────┼──────────────────────────┤
│ my-org/infra-configs    │  87   │ CRITICAL │ Terraform state files    │
│ my-org/backend-api      │  63   │ HIGH     │ .env file present        │
│ my-org/frontend-app     │  31   │ MEDIUM   │ package.json internals   │
│ my-org/public-docs      │   8   │ LOW      │ No significant signals   │
└─────────────────────────┴───────┴──────────┴──────────────────────────┘

⚠  1 CRITICAL repository found — immediate action required!
```

### JSON Report Structure

```json
{
  "generated_at": "2024-01-15T10:30:00Z",
  "organization": "my-org",
  "total_repos_scanned": 42,
  "summary": {
    "critical": 1,
    "high": 1,
    "medium": 1,
    "low": 1
  },
  "repositories": [
    {
      "name": "infra-configs",
      "full_name": "my-org/infra-configs",
      "url": "https://github.com/my-org/infra-configs",
      "score": 87,
      "severity": "critical",
      "category_scores": {
        "secrets": 35,
        "infrastructure": 40,
        "documentation": 5,
        "dependencies": 5,
        "cicd": 2
      },
      "signals": [
        {
          "rule_id": "terraform_state",
          "category": "infrastructure",
          "weight": 20,
          "matched_path": "terraform/prod.tfstate",
          "description": "Terraform state file may contain sensitive resource details"
        }
      ],
      "recommendations": [
        "Make this repository private immediately",
        "Rotate any secrets or credentials that may have been exposed",
        "Add *.tfstate to .gitignore and purge from git history"
      ]
    }
  ]
}
```

---

## Required GitHub Token Scopes

The GitHub personal access token (classic) needs the following scopes:

- `read:org` — to list organization repositories
- `public_repo` — to read public repository contents

For GitHub Apps or fine-grained tokens:
- `Repository contents: Read`
- `Organization: Read`

---

## Development

### Setup

```bash
git clone https://github.com/example/repo_auditor.git
cd repo_auditor
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=repo_auditor --cov-report=html

# Run specific test file
pytest tests/test_scorer.py -v
```

### Project Structure

```
repo_auditor/
├── __init__.py          # Package init, version constant
├── cli.py               # CLI entry point (argparse + Rich)
├── github_client.py     # PyGithub wrapper
├── scanner.py           # File tree walker, signal collector
├── scorer.py            # Weighted risk heuristics
├── rules.py             # Detection rules (regex, globs, weights)
├── reporter.py          # JSON + HTML report generation
├── models.py            # Shared dataclasses
└── templates/
    └── report.html.j2   # Jinja2 HTML report template
tests/
├── test_scorer.py
├── test_scanner.py
├── test_rules.py
└── test_reporter.py
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.
