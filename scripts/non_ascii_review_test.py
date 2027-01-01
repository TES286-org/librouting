#!/usr/bin/env python3
"""Unit tests for scripts/non_ascii_review.py."""
import contextlib
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import non_ascii_review as m

ARROW = "\u2192"
EMDASH = "\u2014"


def test_added_non_ascii_line_is_found_at_its_new_line_number():
    patch = (
        "@@ -1,3 +1,4 @@\n"
        " context\n"
        "-old\n"
        "+plain arrow " + ARROW + "\n"
        "+next\n"
    )
    findings = m.parse_patch("docs/example.md", patch)
    assert findings == [m.Finding("docs/example.md", 2, "plain arrow " + ARROW)], findings


def test_removed_and_context_non_ascii_lines_are_not_flagged():
    patch = (
        "@@ -1,2 +1,2 @@\n"
        "-removed " + ARROW + "\n"
        " context " + EMDASH + "\n"
        "+clean replacement\n"
    )
    findings = m.parse_patch("file.txt", patch)
    assert findings == [], findings


def test_line_numbers_reset_and_advance_across_hunks():
    patch = (
        "@@ -2,2 +2,3 @@\n"
        " keep\n"
        "+first " + ARROW + "\n"
        " tail\n"
        "@@ -20,1 +21,2 @@\n"
        "+second " + EMDASH + "\n"
        " end\n"
    )
    findings = m.parse_patch("src/lib.rs", patch)
    assert findings == [
        m.Finding("src/lib.rs", 3, "first " + ARROW),
        m.Finding("src/lib.rs", 21, "second " + EMDASH),
    ], findings


def test_missing_patch_counts_only_files_with_additions_as_skipped():
    files = [
        {"filename": "img.bin", "additions": 0},
        {"filename": "huge.txt", "additions": 12},
        {"filename": "ok.txt", "additions": 1, "patch": "@@ -0,0 +1 @@\n+ok\n"},
    ]
    findings, skipped = m.collect_findings(files)
    assert findings == [], findings
    assert skipped == 1, skipped


def test_collect_findings_walks_every_file():
    files = [
        {"filename": "a.txt", "patch": "@@ -0,0 +1 @@\n+a" + ARROW + "\n"},
        {"filename": "b.txt", "patch": "@@ -0,0 +1 @@\n+b\n"},
        {"filename": "c.txt", "patch": "@@ -0,0 +1 @@\n+c" + EMDASH + "\n"},
    ]
    findings, skipped = m.collect_findings(files)
    assert findings == [
        m.Finding("a.txt", 1, "a" + ARROW),
        m.Finding("c.txt", 1, "c" + EMDASH),
    ], findings
    assert skipped == 0


def test_escape_for_comment_keeps_output_ascii():
    text = "a" + ARROW + "b\t" + "\u00e9" + "\U0001f600" + "\x1b"
    assert m.escape_for_comment(text) == "a\\u2192b\\t\\u00e9\\U0001f600\\x1b"
    assert m.escape_for_comment(text).isascii()


def test_comment_is_advisory_and_lists_escaped_findings():
    findings = [
        m.Finding("docs/a.md", 4, "go " + ARROW + " here"),
        m.Finding("docs/b.md", 9, "dash " + EMDASH),
    ]
    body = m.build_comment(findings, skipped=2)
    assert body.startswith(m.MARKER + "\n"), body
    assert body.isascii(), "the bot comment must stay ASCII-only too"
    assert "2 line(s)" in body, body
    assert "2 file(s)" in body, body
    assert "automatic rejection" in body, body
    assert "check does not fail" in body, body
    assert "docs/a.md:4: go \\u2192 here" in body, body
    assert "docs/b.md:9: dash \\u2014" in body, body
    assert "2 changed file(s) had no textual patch" in body, body
    assert body.endswith("\n")


def test_comment_caps_the_listing_at_one_hundred_findings():
    findings = [m.Finding("big.txt", i + 1, "x" + ARROW) for i in range(105)]
    body = m.build_comment(findings)
    assert "Showing the first 100 of 105 findings." in body, body
    assert "big.txt:100:" in body, body
    assert "big.txt:101:" not in body, body


def test_comment_fence_grows_when_content_contains_backticks():
    body = m.build_comment([m.Finding("a.md", 1, "code " + "```" + ARROW)])
    assert "````text\n" in body, body
    assert "\n````\n" in body, body


class FakeApi:
    def __init__(self, files, comments=None):
        self.files = files
        self.comments = comments or []
        self.calls = []

    def paginated(self, path):
        if path.startswith("pulls/"):
            return iter(self.files)
        if path.startswith("issues/") and path.endswith("/comments"):
            return iter(self.comments)
        raise AssertionError(f"unexpected paginated path: {path}")

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        if method == "POST":
            return {"id": 1}
        return None


def run_review(api, pr_number="42"):
    with contextlib.redirect_stdout(io.StringIO()):
        return m.review_pull_request(api, pr_number)


def test_review_creates_a_comment_when_findings_exist():
    files = [{"filename": "a.rs", "patch": "@@ -0,0 +1 @@\n+// " + ARROW + "\n"}]
    api = FakeApi(files)
    assert run_review(api) == 0
    assert len(api.calls) == 1, api.calls
    method, path, payload = api.calls[0]
    assert method == "POST", method
    assert path == "issues/42/comments", path
    assert m.MARKER in payload["body"], payload
    assert "a.rs:1: // \\u2192" in payload["body"], payload


def test_review_updates_the_existing_bot_comment():
    files = [{"filename": "a.rs", "patch": "@@ -1 +1 @@\n-old\n+// " + ARROW + "\n"}]
    existing = {
        "id": 77,
        "body": m.MARKER + "\nold",
        "user": {"login": m.BOT_LOGIN},
    }
    api = FakeApi(files, [existing])
    assert run_review(api) == 0
    assert len(api.calls) == 1, api.calls
    method, path, payload = api.calls[0]
    assert method == "PATCH", method
    assert path == "issues/comments/77", path
    assert "a.rs:1:" in payload["body"], payload


def test_review_ignores_a_marker_posted_by_a_human():
    files = [{"filename": "a.rs", "patch": "@@ -1 +1 @@\n-old\n+// " + ARROW + "\n"}]
    fake_human = {
        "id": 12,
        "body": m.MARKER + "\nnot the bot",
        "user": {"login": "someone"},
    }
    api = FakeApi(files, [fake_human])
    assert run_review(api) == 0
    assert len(api.calls) == 1, api.calls
    method, path, _ = api.calls[0]
    assert method == "POST", method
    assert path == "issues/42/comments", path


def test_review_deletes_the_stale_comment_when_clean():
    existing = {
        "id": 77,
        "body": m.MARKER + "\nold",
        "user": {"login": m.BOT_LOGIN},
    }
    api = FakeApi(
        [{"filename": "a.rs", "patch": "@@ -1 +1 @@\n-old\n+clean\n"}],
        [existing],
    )
    assert run_review(api) == 0
    assert api.calls == [("DELETE", "issues/comments/77", None)], api.calls


def test_review_is_clean_and_silent_without_findings_or_comments():
    api = FakeApi(
        [{"filename": "a.rs", "patch": "@@ -1 +1 @@\n-old\n+clean\n"}]
    )
    assert run_review(api) == 0
    assert api.calls == [], api.calls


class FakePullApi:
    def __init__(self, pulls):
        self.pulls = pulls
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        assert method == "GET", method
        return self.pulls


def test_resolve_pr_number_keeps_an_explicit_number():
    api = FakePullApi([])
    assert m.resolve_pr_number(api, "42", "o", "b", "sha") == "42"
    assert api.calls == []


def test_resolve_pr_number_finds_fork_pull_request_by_head_branch():
    api = FakePullApi(
        [
            {"number": 7, "head": {"sha": "old"}},
            {"number": 8, "head": {"sha": "new"}},
        ]
    )
    assert m.resolve_pr_number(api, "", "alice", "fix/docs", "new") == "8"
    method, path, _ = api.calls[0]
    assert method == "GET"
    assert path.startswith("pulls?"), path
    assert "head=alice%3Afix%2Fdocs" in path, path


def test_resolve_pr_number_falls_back_to_first_open_pull_request():
    api = FakePullApi([{"number": 9, "head": {"sha": "other"}}])
    assert m.resolve_pr_number(api, None, "alice", "topic", "missing") == "9"


def test_resolve_pr_number_skips_when_no_pull_request_matches():
    api = FakePullApi([])
    assert m.resolve_pr_number(api, "", "alice", "gone", "sha") is None
    api = FakePullApi([])
    assert m.resolve_pr_number(api, "null", "", "topic", "sha") is None


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"FAIL: {t.__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
