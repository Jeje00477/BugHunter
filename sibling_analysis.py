#!/usr/bin/env python3
"""Stage 2 of the BugHunter pipeline: sibling-analysis packet builder.

Stage 1 says *which* security fix to look at. Stage 2 turns one fix into an
actionable hunt packet: it pulls the fix's diff, extracts the symbols the patch
touched (changed identifiers + the enclosing methods), and greps a local clone
for every OTHER place those same symbols are used that the patch did NOT touch.
Those untouched call-sites are the candidate siblings (the A->B regression bet).

Deterministic data-gathering only; the judgement — "is this sibling actually the
same bug, and is it attacker-reachable?" — stays with the human/Claude, framed by
the question this script prints at the end.

Usage:
  python sibling_analysis.py owner/repo --sha <commit> [--src <local clone>]
                             [--top N] [--out packet.md]
  python sibling_analysis.py --self-test

--src enables the sibling grep (needs a git clone of the repo). Without it you
still get the diff + extracted symbols + the hunt question.
"""
import argparse
import json
import re
import subprocess
import sys

from regression_leads import run_gh  # reuse Stage 1's authed `gh api` wrapper

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")

# files that aren't logic to hunt siblings in (tests, data, generated, markup)
SKIP_SUFFIX = (".md", ".sql", ".yml", ".yaml", ".scss", ".css", ".xml",
               ".lock", ".json", ".txt")


def _win(p):
    """git.exe (native Windows) doesn't grok MSYS `/c/Users/...` paths; fix to C:/..."""
    m = re.match(r"^/([A-Za-z])/(.*)", p)
    return "%s:/%s" % (m.group(1).upper(), m.group(2)) if m else p


def _is_code(path):
    return not ("spec" in path or "/test" in path or path.startswith(".github")
                or "/locales/" in path or path.endswith(SKIP_SUFFIX))


def _code_files(files):
    return [f for f in files if _is_code(f["filename"])]


def distinctive(sym):
    """Worth grepping as a sibling signal: specific enough not to match everything."""
    return "_" in sym or len(sym) >= 10

# identifiers too generic to be worth grepping as a sibling signal
STOP = {
    # keywords / common tokens across ruby/js/py
    "self", "true", "false", "null", "nil", "none", "return", "const", "class",
    "def", "end", "function", "import", "from", "else", "elsif", "then", "this",
    "async", "await", "void", "public", "private", "module", "require", "while",
    "unless", "yield", "super", "raise", "throw", "catch", "begin", "ensure",
    "attr_reader", "attr_accessor", "attr_writer", "params", "value", "result",
    "string", "integer", "boolean", "array", "hash", "object", "error", "data",
    "name", "type", "index", "length", "count", "first", "last", "each", "map",
}


def fetch_commit(repo, sha):
    """Full commit JSON incl. per-file patches (gh includes patches by default)."""
    return json.loads(run_gh("repos/%s/commits/%s" % (repo, sha)))


def changed_symbols(files):
    """From a commit's files[], return (symbol->diff-frequency, enclosing-defs set).

    A symbol is any identifier on an added/removed line. Enclosing-def names come
    from git's hunk headers (`@@ ... @@ def foo`) — those are the methods the fix
    lives in, the highest-value things to hunt for callers of.
    """
    freq, defs = {}, set()
    for f in _code_files(files):
        for line in (f.get("patch") or "").splitlines():
            if line.startswith("@@"):
                for m in IDENT.findall(line.split("@@")[-1]):
                    if m.lower() not in STOP:
                        defs.add(m)
                continue
            if line[:1] in "+-" and not line.startswith(("+++", "---")):
                for m in IDENT.findall(line[1:]):
                    if m.lower() not in STOP:
                        freq[m] = freq.get(m, 0) + 1
    return freq, defs


def rank_symbols(freq, defs, top):
    """Order symbols by hunt value: enclosing defs first, then snake_case /
    frequency. Distinctive names (long, underscored) beat short generic ones."""
    def score(sym):
        s = min(freq.get(sym, 0), 4)        # cap so generic high-freq tokens don't win
        if sym in defs:
            s += 8                            # the methods the fix lives in = best siblings
        if distinctive(sym):
            s += 6                            # specific names beat File/path/join noise
        s += min(len(sym), 20) // 4
        return s
    syms = set(freq) | defs
    return sorted(syms, key=lambda x: (score(x), x), reverse=True)[:top]


def sibling_sites(src, symbol, patched, limit=12):
    """Other call-sites of `symbol` in the clone, excluding the patched files."""
    r = subprocess.run(
        ["git", "-C", _win(src), "grep", "-nF", "-e", symbol],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    out = []
    for line in r.stdout.splitlines():
        path = line.split(":", 1)[0]
        if path in patched or not _is_code(path):
            continue
        out.append(line)
        if len(out) >= limit:
            break
    return out


def build_packet(repo, sha, commit, symbols, siblings):
    subject = (commit.get("commit", {}).get("message") or "").split("\n")[0]
    patched = [f["filename"] for f in commit.get("files", [])]
    out = [
        "# Sibling-analysis packet: %s @ %s" % (repo, sha[:9]),
        "_%s_\n" % subject,
        "## Fix touched %d file(s)" % len(patched),
        "".join("- `%s`\n" % p for p in patched),
        "## Candidate sibling symbols (what the fix operated on)",
        ", ".join("`%s`" % s for s in symbols) or "(none extracted)",
        "",
        "## Untouched call-sites to audit (A->B regression bets)",
    ]
    if siblings is None:
        out.append("_(run with --src <clone> to list sibling call-sites)_\n")
    elif not any(siblings.values()):
        out.append("_No other call-sites found — fix likely covers the whole surface._\n")
    else:
        for sym, hits in siblings.items():
            if not hits:
                continue
            out.append("### `%s` — %d site(s)" % (sym, len(hits)))
            out += ["- `%s`" % h for h in hits]
            out.append("")
    out += [
        "## Hunt question (for Claude / you)",
        "> Read the diff of this fix. For each untouched call-site above, decide: "
        "does it perform the SAME operation the fix corrected, is it missing the SAME "
        "guard, and can a real attacker reach it? Keep only sites that are all three; "
        "drop the rest with a one-line reason.",
    ]
    return "\n".join(out)


def analyze(repo, sha, src, top):
    commit = fetch_commit(repo, sha)
    freq, defs = changed_symbols(commit.get("files", []))
    symbols = rank_symbols(freq, defs, top)
    patched = {f["filename"] for f in commit.get("files", [])}
    siblings = None
    if src:
        # only grep distinctive symbols — generic ones match everything, no signal
        siblings = {s: sibling_sites(src, s, patched) for s in symbols if distinctive(s)}
    return build_packet(repo, sha, commit, symbols, siblings)


def self_test():
    files = [{
        "filename": "lib/file_helper.rb",
        "patch": "@@ -45,6 +45,10 @@ def self.contained_path(path, *dirs)\n"
                 "-    old_prefix_check(path)\n"
                 "+    path_has_dot_segments?(path)\n"
                 "+    contained_path_without_symlinks(path, dirs)\n",
    }]
    freq, defs = changed_symbols(files)
    assert "path_has_dot_segments" in freq, freq
    assert "contained_path" in defs, defs            # enclosing method from hunk header
    assert "self" not in freq and "def" not in freq  # stoplist applied
    ranked = rank_symbols(freq, defs, 10)
    assert ranked[0] in ("contained_path", "contained_path_without_symlinks"), ranked
    # build_packet must not crash with siblings=None
    pkt = build_packet("x/y", "abc123def", {"files": files, "commit": {"message": "fix"}},
                       ranked, None)
    assert "Hunt question" in pkt and "contained_path" in pkt
    print("self-test OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", nargs="?", help="owner/repo")
    ap.add_argument("--sha", help="commit to analyze")
    ap.add_argument("--src", help="local git clone, enables sibling grep")
    ap.add_argument("--top", type=int, default=12, help="max symbols to hunt")
    ap.add_argument("--out", help="write markdown here instead of stdout")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    if not (args.repo and args.sha):
        ap.error("repo and --sha are required (or use --self-test)")

    packet = analyze(args.repo, args.sha, args.src, args.top)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(packet)
        print("wrote packet -> %s" % args.out)
    else:
        print(packet)


if __name__ == "__main__":
    main()
