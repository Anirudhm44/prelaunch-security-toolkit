"""Product identity and official author profile links (single source of truth)."""
from __future__ import annotations

from . import __version__

PRODUCT_NAME = "AI Application Security Assessment Toolkit"
AUTHOR = "Anirudh M."
GITHUB_URL = "https://github.com/Anirudhm44"
LINKEDIN_URL = "https://www.linkedin.com/in/anirudhm4"
REPOSITORY_NAME = "prelaunch-security-toolkit"
REPOSITORY_URL = f"{GITHUB_URL}/{REPOSITORY_NAME}"
VERSION = __version__


def about_text() -> str:
    """Plain-text attribution used by the `about` CLI command."""
    return "\n".join([
        PRODUCT_NAME,
        f"Version: {VERSION}",
        f"Created by: {AUTHOR}",
        f"GitHub: {GITHUB_URL}",
        f"LinkedIn: {LINKEDIN_URL}",
    ])


def attribution() -> dict[str, str]:
    """Structured, machine-readable attribution for JSON reports."""
    return {
        "project": PRODUCT_NAME,
        "created_by": AUTHOR,
        "maintained_by": AUTHOR,
        "github": GITHUB_URL,
        "linkedin": LINKEDIN_URL,
    }


def footer_lines() -> str:
    """Attribution footer used in generated Markdown and PDF reports."""
    return "\n".join([
        f"Created and maintained by {AUTHOR}",
        f"GitHub: {GITHUB_URL}",
        f"LinkedIn: {LINKEDIN_URL}",
    ])


def markdown_footer() -> str:
    """Attribution footer with clickable Markdown links."""
    return "\n".join([
        f"Created and maintained by [{AUTHOR}]({GITHUB_URL})",
        f"GitHub: [{GITHUB_URL}]({GITHUB_URL})",
        f"LinkedIn: [{LINKEDIN_URL}]({LINKEDIN_URL})",
    ])
