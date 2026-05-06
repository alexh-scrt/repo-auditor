"""repo_auditor - A CLI security tool for scanning GitHub organization repositories.

This package scans public repositories in a GitHub organization and assigns each
one a risk score based on the presence of sensitive content including secrets,
credentials, infrastructure-as-code, internal documentation, and common
misconfiguration patterns.

Example usage::

    from repo_auditor import __version__
    print(__version__)

Or via CLI::

    repo-auditor --org my-org --token $GITHUB_TOKEN
"""

__version__ = "0.1.0"
__author__ = "repo_auditor contributors"
__license__ = "MIT"

__all__ = ["__version__", "__author__", "__license__"]
