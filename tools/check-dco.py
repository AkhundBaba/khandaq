#!/usr/bin/env python3
"""Check DCO trailers on new non-merge commits, without executing submitted code."""
import argparse
import re
import subprocess
import sys

IDENTITY = re.compile(r"^\s*(.+?)\s*<([^<>\r\n]+)>\s*$")


def git(*args, input_text=None):
    return subprocess.run(
        ["git", *args], input=input_text, text=True, capture_output=True, check=True,
    ).stdout


def identity(value):
    match = IDENTITY.fullmatch(value)
    if not match:
        return None
    name, email = match.groups()
    if not name.strip() or "@" not in email or any(c.isspace() for c in email):
        return None
    return name.strip(), email.casefold()


# Dependabot's commits carry a mismatched sign-off, so only this exact identity is exempt.
DEPENDABOT = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")


def missing_signoffs(name, email, body):
    if (name, email) == DEPENDABOT:
        return False
    required = {(name.strip(), email.casefold())}
    signed = set()
    trailers = git("interpret-trailers", "--parse", input_text=body)
    for line in trailers.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip().casefold()
        if key not in {"signed-off-by", "co-authored-by"}:
            continue
        person = identity(value)
        if person is None:
            return True
        if key == "signed-off-by":
            signed.add(person)
        else:
            required.add(person)
    return not required.issubset(signed)


def check(base, head):
    # Resolve refs before forming a revision range, refusing option-like values.
    base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    head = git("rev-parse", "--verify", "--end-of-options", head + "^{commit}").strip()
    commits = git("rev-list", "--no-merges", base + ".." + head).splitlines()
    failed = []
    for commit in commits:
        name, email, body = git("show", "-s", "--format=%an%x00%ae%x00%B", commit).split("\0", 2)
        if missing_signoffs(name, email, body):
            failed.append(commit)
    for commit in failed:
        print(f"FAIL {commit[:12]}: missing or invalid author/co-author DCO sign-off", file=sys.stderr)
    if failed:
        print("Read CONTRIBUTING.md; certify only contributions you may submit. Do not sign for another author.", file=sys.stderr)
        return 1
    print(f"DCO: {len(commits)} new non-merge commit(s) checked.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    try:
        sys.exit(check(args.base, args.head))
    except (subprocess.CalledProcessError, ValueError):
        print("DCO check could not read the commit range or trailers; no pass was issued.", file=sys.stderr)
        sys.exit(2)
