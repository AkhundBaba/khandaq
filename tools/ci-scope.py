#!/usr/bin/env python3
"""Allow only ordinary prose documents to skip the full CI suite.

Unknown paths, executable files, symlinks, and empty diffs require full CI.
Renames are inspected as a deletion plus an addition so moving code into docs
cannot hide the removed code. Errors fail the job instead of issuing a skip.
"""
import argparse
import subprocess
import sys


ROOT_DOCS = {
    "README.md", "CONTRIBUTING.md", "GOVERNANCE.md", "SECURITY.md",
    "CODE_OF_CONDUCT.md", "CHANGELOG.md", "CONTRIBUTORS.md", "AUTHORS.md",
    "SUPPORT.md",
}


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def revision(value):
    return git("rev-parse", "--verify", "--end-of-options", value + "^{commit}").decode().strip()


def changed_files(base, head):
    raw = git("diff", "--no-ext-diff", "--no-textconv", "--raw", "--no-abbrev",
              "--no-renames", "-z", base, head, "--")
    if not raw:
        return []
    fields = raw[:-1].split(b"\0")
    if len(fields) % 2:
        raise ValueError("unexpected Git diff format")
    changes = []
    for metadata, path in zip(fields[::2], fields[1::2]):
        old_mode, new_mode, _, _, status = metadata.decode("ascii").split()
        changes.append((path.decode("utf-8"), old_mode.removeprefix(":"), new_mode, status))
    return changes


def is_document(path, old_mode, new_mode, status):
    prose = path in ROOT_DOCS or (path.startswith("docs/") and path.endswith(".md"))
    return (prose and status in {"A", "M", "D"}
            and old_mode in {"000000", "100644"}
            and new_mode in {"000000", "100644"})


def classify(base, head, merge_base=False):
    base, head = revision(base), revision(head)
    if merge_base:
        base = git("merge-base", base, head).decode().strip()
    changes = changed_files(base, head)
    if not changes or not all(is_document(*change) for change in changes):
        return True
    # Lightweight document checks replace compilation for the prose-only path.
    git("diff", "--no-ext-diff", "--check", base, head, "--")
    for path, _, new_mode, _ in changes:
        if new_mode != "000000":
            content = git("show", f"{head}:{path}").decode("utf-8")
            if "\0" in content:
                raise ValueError("NUL byte in a document")
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--merge-base", action="store_true")
    args = parser.parse_args()
    try:
        full_ci = classify(args.base, args.head, args.merge_base)
    except (subprocess.CalledProcessError, ValueError, UnicodeError) as error:
        print(f"CI scope could not safely classify the change: {error}", file=sys.stderr)
        return 1
    print(f"full_ci={str(full_ci).lower()}")
    print("Full CI required." if full_ci else "Documentation only; lightweight checks passed.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
