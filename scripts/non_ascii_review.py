#!/usr/bin/env python3
"""Advisory review bot for non-ASCII text in pull request diffs.

CONTRIBUTING.md bans non-ASCII characters from text files: use ASCII
spellings such as ``->``, ``--``, ``...`` and straight quotes. This
helper reads the pull request's changed files from the GitHub REST API,
scans only the added lines of each textual patch, and maintains one
sticky comment on the pull request when findings exist.

The check is advisory by design. It never exits non-zero because
findings exist and never blocks a pull request: a legitimate test or a
documented exception still needs reviewer judgement. The comment is
identified by a hidden Markdown marker, so successive pushes update it
instead of piling up comments; when the last finding disappears, the
helper deletes the stale comment.

The workflow sets ``GITHUB_TOKEN`` and ``GITHUB_REPOSITORY`` plus the
pull request number or the head repository, branch and commit needed
to resolve it. The unit tests live in
``scripts/non_ascii_review_test.py``.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterable

MARKER = "<!-- non-ascii-review -->"
BOT_LOGIN = "github-actions[bot]"
MAX_REPORTED = 100
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class Finding:
    filename: str
    line: int
    text: str


def has_non_ascii(text: str) -> bool:
    """Return whether *text* contains any character above U+007F."""
    return any(ord(ch) > 0x7F for ch in text)


def parse_patch(filename: str, patch: str) -> list[Finding]:
    """Return the added lines of *patch* that carry non-ASCII chars.

    GitHub's per-file ``patch`` field starts at the first hunk (there is
    no ``---``/``+++`` file header), so line numbers come straight from
    each ``@@ -old +new @@`` header. Removed and context lines advance
    only the old/new counters as appropriate; a removed non-ASCII line
    is intentionally ignored because the PR does not add it.
    """
    findings: list[Finding] = []
    new_line: int | None = None
    for raw in patch.splitlines():
        m = HUNK.match(raw)
        if m:
            new_line = int(m.group(1))
            continue
        if new_line is None:
            continue
        if raw.startswith("+"):
            text = raw[1:]
            if has_non_ascii(text):
                findings.append(Finding(filename, new_line, text))
            new_line += 1
        elif raw.startswith(" "):
            new_line += 1
        elif raw.startswith("-") or raw.startswith("\\"):
            continue
        # Anything else is outside the hunk grammar; ignore it rather
        # than misnumber later additions.
    return findings


def collect_findings(files: Iterable[dict[str, Any]]) -> tuple[list[Finding], int]:
    """Scan changed-file records; return findings and skipped file count."""
    findings: list[Finding] = []
    skipped = 0
    for f in files:
        filename = str(f.get("filename", "<unknown>"))
        patch = f.get("patch")
        if not isinstance(patch, str) or not patch:
            if int(f.get("additions", 0) or 0) > 0:
                skipped += 1
            continue
        findings.extend(parse_patch(filename, patch))
    return findings, skipped


def escape_for_comment(text: str) -> str:
    """Render *text* as printable ASCII for the review comment."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if ch == "\t":
            out.append("\\t")
        elif cp < 0x20 or cp == 0x7F:
            out.append(f"\\x{cp:02x}")
        elif cp <= 0x7E:
            out.append(ch)
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(f"\\U{cp:08x}")
    return "".join(out)


def build_comment(findings: list[Finding], skipped: int = 0) -> str:
    """Build the sticky comment body for *findings*."""
    files = len({f.filename for f in findings})
    lines = [
        MARKER,
        "**Non-ASCII text check (advisory)**",
        "",
        f"This PR adds {len(findings)} line(s) containing non-ASCII "
        f"characters in {files} file(s). The repository standard is "
        "ASCII-only for text files: use ASCII spellings such as `->`, "
        "`--`, `...`, and straight quotes.",
        "",
        "Replace the characters below, or explain in the PR why a literal "
        "character is required. This comment is a reminder for the author "
        "and reviewers - it is **not** an automatic rejection, and the "
        "check does not fail.",
        "",
    ]
    shown = findings[:MAX_REPORTED]
    listing = "\n".join(
        f"{f.filename}:{f.line}: {escape_for_comment(f.text)}" for f in shown
    )
    fence = "```"
    while fence in listing:
        fence += "`"
    lines.append(f"{fence}text")
    lines.append(listing)
    lines.append(fence)
    if len(findings) > len(shown):
        lines.extend(
            ["", f"Showing the first {len(shown)} of {len(findings)} findings."]
        )
    if skipped:
        lines.extend(
            [
                "",
                f"Note: {skipped} changed file(s) had no textual patch "
                "(binary or too large) and were not scanned.",
            ]
        )
    return "\n".join(lines) + "\n"


class GitHubApi:
    """Minimal GitHub REST client using only the standard library."""

    def __init__(self, base_url: str, repo: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.repo = repo.strip("/")
        self.token = token

    def _url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return f"{self.base_url}/repos/{self.repo}/{path.lstrip('/')}"

    def request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        url = self._url(path)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "librouting-non-ascii-review",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                if not body:
                    return None
                return json.loads(body.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise RuntimeError(
                f"{method} {url} failed: {exc.code} {detail}"
            ) from exc

    def paginated(self, path: str) -> Iterable[Any]:
        page = 1
        sep = "&" if "?" in path else "?"
        while True:
            batch = self.request("GET", f"{path}{sep}per_page=100&page={page}")
            if not isinstance(batch, list) or not batch:
                return
            yield from batch
            if len(batch) < 100:
                return
            page += 1


def find_sticky_comment(api: GitHubApi, pr_number: str | int) -> dict[str, Any] | None:
    """Return this bot's existing sticky comment on the PR, if any."""
    for comment in api.paginated(f"issues/{pr_number}/comments"):
        if not isinstance(comment, dict):
            continue
        body = comment.get("body") or ""
        if MARKER not in body:
            continue
        user = comment.get("user") or {}
        if user.get("login") == BOT_LOGIN:
            return comment
    return None


def resolve_pr_number(
    api: GitHubApi,
    pr_number: str | None,
    head_owner: str | None,
    head_branch: str | None,
    head_sha: str | None,
) -> str | None:
    """Return the open PR number for a workflow run, or None.

    ``workflow_run.pull_requests`` is empty for fork pull requests, so
    the fallback asks the base repository for open pull requests whose
    head is ``head_owner:head_branch`` and prefers the one whose head
    SHA matches the workflow run.
    """
    explicit = (pr_number or "").strip()
    if explicit and explicit.lower() != "null":
        return explicit
    owner = (head_owner or "").strip()
    branch = (head_branch or "").strip()
    if not owner or not branch:
        return None
    query = urllib.parse.urlencode(
        {"state": "open", "head": f"{owner}:{branch}", "per_page": 100}
    )
    pulls = api.request("GET", f"pulls?{query}")
    if not isinstance(pulls, list):
        return None
    candidates = [
        pr for pr in pulls if isinstance(pr, dict) and pr.get("number")
    ]
    if not candidates:
        return None
    sha = (head_sha or "").strip()
    if sha:
        for pr in candidates:
            head = pr.get("head")
            if isinstance(head, dict) and head.get("sha") == sha:
                return str(pr["number"])
    return str(candidates[0]["number"])


def review_pull_request(api: GitHubApi, pr_number: str | int) -> int:
    """Scan the PR and create, update or delete the sticky comment."""
    files = list(api.paginated(f"pulls/{pr_number}/files"))
    findings, skipped = collect_findings(files)
    existing = find_sticky_comment(api, pr_number)

    if findings:
        body = build_comment(findings, skipped)
        if existing is not None:
            api.request(
                "PATCH", f"issues/comments/{existing['id']}", {"body": body}
            )
            action = "updated"
        else:
            api.request("POST", f"issues/{pr_number}/comments", {"body": body})
            action = "posted"
        print(
            f"non-ASCII review: {len(findings)} added line(s) in "
            f"{len({f.filename for f in findings})} file(s); "
            f"{action} advisory comment."
        )
    elif existing is not None:
        api.request("DELETE", f"issues/comments/{existing['id']}")
        print("non-ASCII review: clean; removed the stale advisory comment.")
    else:
        print("non-ASCII review: clean; no non-ASCII added lines.")
    return 0


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    pr_number = os.environ.get("PR_NUMBER")
    if not token or not repo or not pr_number:
        print(
            "GITHUB_TOKEN, GITHUB_REPOSITORY and PR_NUMBER are required",
            file=sys.stderr,
        )
        return 1
    api = GitHubApi(
        os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        repo,
        token,
    )
    resolved = resolve_pr_number(
        api,
        pr_number,
        os.environ.get("HEAD_REPOSITORY_OWNER"),
        os.environ.get("HEAD_BRANCH"),
        os.environ.get("HEAD_SHA"),
    )
    if resolved is None:
        print(
            "non-ASCII review: no open pull request matches this workflow "
            "run; skipping."
        )
        return 0
    return review_pull_request(api, resolved)


if __name__ == "__main__":
    sys.exit(main())
