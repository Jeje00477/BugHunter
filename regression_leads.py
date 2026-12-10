#!/usr/bin/env python3
"""Stage 1 of the BugHunter pipeline: regression lead generator.

Validated workflow: a project's freshest security fixes mark the surface nobody
else has re-reviewed yet, and an *incomplete* fix often leaves a sibling bug in a
code path the patch didn't touch (A->B). This fetches a repo's recent
security-relevant commits via `gh` and ranks them by sibling-hunt EV, so the
expensive reasoning step (Claude reading diffs) is pointed at the best lead first.

Deterministic data-gathering only; the judgement stays with the human/Claude.

Usage:
  python regression_leads.py owner/repo [--limit 30] [--out leads.md]
  python regression_leads.py --self-test
"""
import argparse
import json
import subprocess
import sys
from datetime import date

# bug classes that reward manual sibling hunting (access-control / info-leak heavy)
HIGH_EV = [
    "traversal", "idor", "access control", "permission", "bypass", "privilege",
    "escalation", "leak", "disclos", "ssrf", "unauthor", "auth", "csrf", "injection",
]
# commit subjects that are not real fixes to hunt
NOISE = ["bump", "deps", "dependencies", "changelog", "translation", "lint", "typo"]


def run_gh(endpoint, jq=None):
    """Call `gh api <endpoint>`; return stdout. Raises on non-zero exit."""
    cmd = ["gh", "api", endpoint]
    if jq:
        cmd += ["--jq", jq]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError("gh api failed (%s): %s" % (endpoint, res.stderr.strip()))
    return res.stdout


def search_security_commits(repo, limit):
    """Recent commits whose subject mentions security, newest first."""
    q = "repo:%s+SECURITY" % repo
    jq = ('.items[] | {sha: .sha, date: (.commit.committer.date[0:10]), '
          'msg: (.commit.message | split("\\n")[0])}')
    raw = run_gh(
        "search/commits?q=%s&sort=committer-date&order=desc&per_page=%d" % (q, limit),
        jq=jq,
    )
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def commit_code_files(repo, sha):
    """Changed files for a commit, split into code vs test/doc."""
    raw = run_gh("repos/%s/commits/%s" % (repo, sha), jq=".files[].filename")
    files = [f for f in raw.splitlines() if f.strip()]
    code = [f for f in files if not ("spec" in f or "/test" in f or f.endswith(".md"))]
    return files, code


def score_lead(msg, code_files):
    """Rank a fix by how likely it hides a reachable sibling. Higher = hunt first."""
    m = msg.lower()
    if any(n in m for n in NOISE):
        return 0
    score = sum(3 for k in HIGH_EV if k in m)
    n = len(code_files)
    if n == 1:
        score += 4          # one file touched -> the missed sibling is easy to spot
    elif n <= 3:
        score += 2
    if n >= 5:
        score += 2          # spans many surfaces -> they likely forgot one
    return score


def build_report(repo, leads):
    out = ["# Regression leads: %s" % repo,
           "_generated %s - ranked by sibling-hunt EV_\n" % date.today().isoformat()]
    for rank, ld in enumerate(leads, 1):
        out.append("## %d. [EV %d] %s" % (rank, ld["score"], ld["msg"]))
        out.append("- %s  `%s`" % (ld["date"], ld["sha"][:9]))
        out.append("- code files: %s" % (", ".join(ld["code"]) or "(none)"))
        out.append("- **sibling-hunt prompt:** read this diff; list every other code "
                   "path doing the same operation that the fix did NOT touch, then "
                   "check each for the same bug and whether it is attacker-reachable.\n")
    return "\n".join(out)


def gather(repo, limit):
    leads = []
    for c in search_security_commits(repo, limit):
        if any(n in c["msg"].lower() for n in NOISE):
            continue                        # skip noise before spending an API call
        _, code = commit_code_files(repo, c["sha"])
        c["code"], c["score"] = code, score_lead(c["msg"], code)
        if c["score"] > 0:
            leads.append(c)
    leads.sort(key=lambda x: x["score"], reverse=True)
    return leads


def self_test():
    assert score_lead("DEPS: Bump dependencies", ["Gemfile.lock"]) == 0
    assert score_lead("SECURITY: Reject unsafe upload file paths", ["lib/file.rb"]) > \
        score_lead("FEATURE: add a button", ["app/x.rb", "app/y.rb", "app/z.rb", "app/w.rb"])
    traversal = score_lead("SECURITY: path traversal bypass", ["lib/a.rb"])
    multi = score_lead("SECURITY: leaked to unauthorized readers via 5 surfaces",
                       ["a.rb", "b.rb", "c.rb", "d.rb", "e.rb"])
    assert traversal > 0 and multi > 0
    print("self-test OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", nargs="?", help="owner/repo, e.g. discourse/discourse")
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--out", help="write markdown here instead of stdout")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    if not args.repo:
        ap.error("repo is required (or use --self-test)")

    leads = gather(args.repo, args.limit)
    report = build_report(args.repo, leads)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print("wrote %d leads -> %s" % (len(leads), args.out))
    else:
        print(report)


if __name__ == "__main__":
    main()
