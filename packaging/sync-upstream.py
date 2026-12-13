#!/usr/bin/env python3
"""Fast-forward a mirror of one of our upstreams, and offer it as a merge.

Run by .github/workflows/sync-upstream.yml (apt-repo-action's
docs/packaging.md, "Workflows"), once for each thing this repository
follows:

    upstream  https://thekelleys.org.uk/git/dnsmasq.git master
              -> branch `upstream`; pull request "Merge upstream <describe>"
                 from `sync/upstream`
    debian    https://thekelleys.org.uk/git/dnsmasq-debian.git master (Debian's
              packaging: the Vcs-Git Debian's debian/control names)
              -> branch `dnsmasq-debian/kelley/master`; pull request
                 "Merge Debian packaging <version>" from `sync/debian`

For each:
1. Fetch the source's branch and fast-forward our mirror branch to it. A
   source whose history was rewritten (not a fast-forward) stops the run:
   the mirror only ever fast-forwards. So does a release tag (`v[0-9]*`)
   that upstream moved, since the packages' versions come from those.
2. If `packaging` already contains it, stop.
3. Otherwise bring the sync branch up to date with `packaging`, merge the
   mirror into it with the pull request's title as the commit message, and
   open that pull request. A conflicting merge stops the run with what to do
   by hand. If it is already open, somebody may be working on it: commits on
   the sync branch are kept and merged with, the description is never
   touched, new upstream commits are announced in a comment, and the title
   follows them only while it is still one that this script wrote.
4. Start deb.yml on the sync branch, since a pull request opened with the
   workflow's own token starts no workflows, unless it has already been
   started for that commit.

Never force-pushes: every push here is a fast-forward, or it fails.

Needs git and gh (GH_TOKEN), and a checkout with full history.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys

SOURCES = {
    "upstream": {
        "url": "https://thekelleys.org.uk/git/dnsmasq.git",
        "branch": "master",
        "mirror": "upstream",
        "sync": "sync/upstream",
        "title": r"Merge upstream \S+",  # as title_for() writes it
        "tags": True,
    },
    "debian": {
        "url": "https://thekelleys.org.uk/git/dnsmasq-debian.git",
        "branch": "master",
        "mirror": "dnsmasq-debian/kelley/master",
        "sync": "sync/debian",
        "title": r"Merge Debian packaging \S+",
        "tags": False,
    },
}
# The release tags that the packages' versions come from.
RELEASE_TAGS = "v[0-9]*"


def run(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout.strip():
        print(r.stdout.rstrip())
    if r.stderr.strip():
        print(r.stderr.rstrip(), file=sys.stderr)
    if check and r.returncode != 0:
        fail(f"{' '.join(cmd)} exited {r.returncode}")
    return r


def out(*cmd: str) -> str:
    return run(*cmd).stdout.strip()


def fail(message: str) -> None:
    print(f"::error::{message}", flush=True)
    sys.exit(1)


def exists(ref: str) -> bool:
    return run("git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False).returncode == 0


def is_ancestor(a: str, b: str) -> bool:
    return run("git", "merge-base", "--is-ancestor", a, b, check=False).returncode == 0


def tags_under(prefix: str) -> dict[str, str]:
    """tag name -> object, for the refs under prefix."""
    lines = subprocess.run(["git", "for-each-ref", "--format=%(objectname) %(refname)", prefix],
                           capture_output=True, text=True, check=True).stdout.splitlines()
    return {ref[len(prefix):]: sha for sha, ref in (line.split() for line in lines)}


def check_tags(prefix: str, url: str) -> list[str]:
    """Stop if a release tag fetched to prefix isn't where ours is; return the
    names of those we don't have yet, now tagged here too."""
    theirs, ours = tags_under(prefix), tags_under("refs/tags/")
    releases = {tag: sha for tag, sha in theirs.items() if fnmatch.fnmatchcase(tag, RELEASE_TAGS)}
    moved = [f"{tag} from {ours[tag][:12]} to {sha[:12]}" for tag, sha in releases.items()
             if ours.get(tag, sha) != sha]
    if moved:
        fail(f"{url} moved release tags: {', '.join(moved)}. Nothing was pushed; decide by "
             "hand what to do (packaging/README.md, \"Mirrors\").")
    new = [tag for tag in releases if tag not in ours]
    for tag in new:
        run("git", "update-ref", f"refs/tags/{tag}", releases[tag])
    return new


def title_for(name: str, tip: str) -> str:
    if name == "upstream":
        return f"Merge upstream {out('git', 'describe', '--tags', tip)}"
    first = out("git", "show", f"{tip}:debian/changelog").splitlines()[0]
    m = re.match(r"\S+ \(([^)\s]+)\)", first)
    if not m:
        fail(f"can't read the version from debian/changelog: {first!r}")
    return f"Merge Debian packaging {m.group(1)}"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("source", choices=sorted(SOURCES))
    ap.add_argument("--base", default="packaging", help="the branch to offer the merge to")
    args = ap.parse_args()
    base = args.base
    if not exists(f"origin/{base}"):
        fail(f"there is no branch {base}")
    s = SOURCES[args.source]
    fetched = f"refs/sync/{args.source}"

    # 1. Fast-forward the mirror.
    refspecs = [f"+refs/heads/{s['branch']}:{fetched}"]
    if s["tags"]:
        refspecs.append(f"+refs/tags/*:{fetched}-tags/*")
    run("git", "fetch", "--no-tags", s["url"], *refspecs)
    new_tags = check_tags(f"{fetched}-tags/", s["url"]) if s["tags"] else []
    tip = out("git", "rev-parse", fetched)
    mirror = f"origin/{s['mirror']}"
    if exists(mirror) and not is_ancestor(mirror, tip):
        fail(f"{s['url']} {s['branch']} ({tip[:12]}) is not a fast-forward of {s['mirror']} "
             f"({out('git', 'rev-parse', '--short=12', mirror)}): upstream rewrote its history. "
             "Nothing was pushed; decide by hand what to do.")
    if not exists(mirror) or out("git", "rev-parse", mirror) != tip:
        run("git", "push", "origin", f"{tip}:refs/heads/{s['mirror']}")
    else:
        print(f"{s['mirror']} is already at {tip[:12]}")
    if new_tags:
        # Upstream's release tags, which `git describe` (the pull request's
        # title, and dnsmasq's own version string) needs.
        run("git", "push", "origin", *(f"refs/tags/{tag}" for tag in new_tags))

    # 2. Already merged?
    packaging = f"origin/{base}"
    if is_ancestor(tip, packaging):
        print(f"{base} already contains {s['mirror']} ({tip[:12]}): nothing to merge")
        return

    # 3. The merge, on the sync branch, and its pull request.
    title = title_for(args.source, tip)
    sync = s["sync"]
    start = f"origin/{sync}" if exists(f"origin/{sync}") else packaging
    run("git", "checkout", "--detach", start)
    if not is_ancestor(packaging, "HEAD"):
        if run("git", "merge", "--no-edit", packaging, check=False).returncode != 0:
            run("git", "merge", "--abort", check=False)
            fail(f"{sync} doesn't merge cleanly with {base}: merge {base} "
                 f"into {sync} by hand and push it, or delete {sync} to start it afresh.")
    merged = False
    if is_ancestor(tip, "HEAD"):
        print(f"{sync} already contains {tip[:12]}")
    elif run("git", "merge", "--no-ff", "-m", title, tip, check=False).returncode == 0:
        merged = True
    else:
        run("git", "merge", "--abort", check=False)
        fail(f"merging {s['mirror']} ({tip[:12]}) into {base} conflicts. By hand: "
             f"git checkout -B {sync} origin/{base} && git merge --no-ff {tip[:12]} "
             f"-m '{title}', resolve, push {sync}, then run this workflow again.")
    run("git", "push", "origin", f"HEAD:refs/heads/{sync}")

    # --head matches the name alone, so also a fork's branch of that name: not ours.
    prs = [pr for pr in json.loads(out("gh", "pr", "list", "--head", sync, "--base", base,
                                       "--state", "open", "--limit", "1000",
                                       "--json", "number,title,isCrossRepository"))
           if not pr["isCrossRepository"]]
    if not prs:
        body = (f"{s['url']} `{s['branch']}` is at {tip[:12]}, which `{base}` doesn't contain "
                f"yet. `{s['mirror']}` has been fast-forwarded to it; this merges it.\n\n"
                f"Opened by `.github/workflows/sync-upstream.yml`. While this is open, later runs "
                f"merge newer commits into `{sync}` and say so in a comment; they keep commits "
                f"pushed to `{sync}`, and this description.\n\nMerge with a merge commit, never "
                f"squash or rebase (docs/packaging.md in mithro/apt-repo-action). Its build is a "
                f"`workflow_dispatch` run of `deb.yml` on `{sync}`, since a pull request opened by "
                f"a workflow starts no checks of its own.\n")
        run("gh", "pr", "create", "--head", sync, "--base", base,
            "--title", title, "--body", body)
    elif merged:
        pr = prs[0]
        if pr["title"] != title and re.fullmatch(s["title"], pr["title"]):
            run("gh", "pr", "edit", str(pr["number"]), "--title", title)
        run("gh", "pr", "comment", str(pr["number"]), "--body",
            f"`{s['mirror']}` has moved to {tip[:12]}, now merged into `{sync}`: {title}")

    # 4. Build it, once per commit: deb.yml publishes only from the default branch.
    head = out("git", "rev-parse", "HEAD")
    builds = json.loads(out("gh", "run", "list", "--workflow", "deb.yml", "--commit", head,
                            "--event", "workflow_dispatch", "--json", "databaseId"))
    if builds:
        print(f"{sync} ({head[:12]}) has already been built: run {builds[0]['databaseId']}")
    else:
        run("gh", "workflow", "run", "deb.yml", "--ref", sync)


if __name__ == "__main__":
    main()
