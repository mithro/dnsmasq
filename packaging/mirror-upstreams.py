#!/usr/bin/env python3
"""Mirror every branch and tag of the repositories we follow into this one.

Run daily by .github/workflows/mirror-upstreams.yml. The mirrors follow
their source exactly, including a branch or tag the source rewrote or
moved (a forced update). They are there to keep every published ref of
upstream, whatever happens to it upstream, not to build from.

The build follows two branches that packaging/sync-upstream.py merges, and
those only ever fast-forward. `upstream` is never written here.
`dnsmasq-debian/kelley/master` is, but if its source rewrote it, it is left
as it was and the run fails: moving it would hide the rewrite from
sync-upstream.py, which compares the source with it. The same goes for
dnsmasq's release tags, `v[0-9]*`, which the packages' versions come from.

    source                                            branches -> here
    https://thekelleys.org.uk/git/dnsmasq.git         refs/heads/<b>          -> <b>
                                                      refs/remotes/origin/<b> -> <b>, unless a head <b> exists
                                                      refs/remotes/<r>/<b>    -> <r>/<b>
    https://thekelleys.org.uk/git/dnsmasq-debian.git  refs/heads/<b> -> dnsmasq-debian/kelley/<b>
    https://salsa.debian.org/debian/dnsmasq.git       refs/heads/<b> -> dnsmasq-debian/debian/salsa/<b>
    https://git.dgit.debian.org/dnsmasq               refs/heads/<b> -> dnsmasq-debian/debian/dgit/<b>

thekelleys' dnsmasq.git publishes a single head, `master`. Its other
branches are only published as the refs/remotes/* of Simon Kelley's own
clone, so those are mirrored too: `origin` under bare names (as the
branches `aws`, `rfc7440`, ... always were here), any other remote under
its name.

Every source's tags go to refs/tags/<t>. Tags are one namespace, so if two
sources have the same tag at different objects, the one listed first
above wins, and the run says so.

Nothing of ours is ever written. Every branch the mirror pushes is recorded
in refs/mirrored/<branch>, at the commit it pushed, and a branch is only
overwritten while it is still at its record. One that we made, or that
somebody has pushed to since, is left alone, and the run fails saying so. So
does a source ref that would land on `packaging`, `upstream`,
`github-actions`, `sync/*`, `convention/*`, `mithro/*` or
`dnsmasq-debian/mithro/*`, even if there is no such branch. The first run
finds no records: it takes over the branches that an earlier version made,
which are those it can fast-forward.

Nothing is deleted either: a ref that has gone from its source stays here.
The run lists those under dnsmasq-debian/kelley/* and
dnsmasq-debian/debian/*.

Needs git, and a checkout of this repository with every branch and tag
(actions/checkout with fetch-depth: 0), so a push sends only new objects.
"""
from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys

SOURCES = [
    ("thekelleys", "https://thekelleys.org.uk/git/dnsmasq.git", None),
    ("kelley", "https://thekelleys.org.uk/git/dnsmasq-debian.git", "dnsmasq-debian/kelley/"),
    ("salsa", "https://salsa.debian.org/debian/dnsmasq.git", "dnsmasq-debian/debian/salsa/"),
    ("dgit", "https://git.dgit.debian.org/dnsmasq", "dnsmasq-debian/debian/dgit/"),
]
OURS = ["packaging", "upstream", "github-actions", "sync/*", "convention/*",
        "mithro/*", "dnsmasq-debian/mithro/*"]
# The branch sync-upstream.py merges from and also pushes: fast-forward only.
FAST_FORWARD = ["dnsmasq-debian/kelley/master"]
# The release tags that the packages' versions come from: never moved.
RELEASE_TAGS = "refs/tags/v[0-9]*"
FETCHED = "refs/mirror"
RECORDS = "refs/mirrored/"
PUSH_BATCH = 100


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


def fail(message: str) -> None:
    print(f"::error::{message}", flush=True)
    sys.exit(1)


def refs(*cmd: str) -> dict[str, str]:
    """ref -> object, from git for-each-ref or git ls-remote output."""
    r = subprocess.run(cmd, capture_output=True, text=True, check=True)
    out = {}
    for line in r.stdout.splitlines():
        sha, ref = line.split()
        if not ref.endswith("^{}"):
            out[ref] = sha
    return out


def is_ours(branch: str) -> bool:
    return any(fnmatch.fnmatchcase(branch, pattern) for pattern in OURS)


def contains(new: str, old: str, ref: str) -> bool:
    """Whether new is old or a descendant of it; old is ref's commit here."""
    if run("git", "cat-file", "-e", old, check=False).returncode != 0:
        run("git", "fetch", "--no-tags", "origin", ref)  # pushed since the checkout
    return run("git", "merge-base", "--is-ancestor", old, new, check=False).returncode == 0


def wanted() -> tuple[dict[str, tuple[str, str]], list[str], list[str]]:
    """Fetch every source; return {our ref: (object, fetched ref)}, warnings and errors."""
    want: dict[str, tuple[str, str]] = {}
    warnings = []
    errors = []
    for name, url, prefix in SOURCES:
        base = f"{FETCHED}/{name}"
        run("git", "fetch", "--no-tags", "--prune", url,
            f"+refs/heads/*:{base}/heads/*",
            f"+refs/remotes/*:{base}/remotes/*",
            f"+refs/tags/*:{base}/tags/*")
        got = refs("git", "for-each-ref", "--format=%(objectname) %(refname)", f"{base}/")
        heads = {r[len(f"{base}/heads/"):] for r in got if r.startswith(f"{base}/heads/")}
        for ref, sha in sorted(got.items()):
            kind, _, rest = ref[len(base) + 1:].partition("/")
            if kind == "tags":
                dst = f"refs/tags/{rest}"
                if dst in want and want[dst][0] != sha:
                    warnings.append(f"tag {rest}: {name} has it at {sha[:12]}, an earlier "
                                    f"source at {want[dst][0][:12]}; kept the earlier one")
                    continue
                want.setdefault(dst, (sha, ref))
                continue
            if kind == "heads":
                branch = rest
            elif kind == "remotes" and prefix is None:
                remote, _, b = rest.partition("/")
                if b == "HEAD":
                    continue
                if remote != "origin":
                    branch = f"{remote}/{b}"
                elif b in heads:
                    continue  # the head is the real branch; this is a stale copy of it
                else:
                    branch = b
            else:
                continue  # a packaging source's refs/remotes: not published branches
            branch = (prefix or "") + branch
            if is_ours(branch):
                errors.append(f"{url} {ref[len(base) + 1:]} would be our branch {branch}: skipped")
                continue
            want[f"refs/heads/{branch}"] = (sha, ref)
    return want, warnings, errors


def plan(want: dict[str, tuple[str, str]], have: dict[str, str]) -> tuple[dict[str, list[str]], list[str]]:
    """What to push, {our ref: git push arguments}, and what was refused and why.

    A branch and its record are pushed together, and only if both are still
    what they are in have (the lease), so nothing pushed meanwhile is lost.
    """
    pushes: dict[str, list[str]] = {}
    errors = []
    first_run = not any(ref.startswith(RECORDS) for ref in have)
    for dst, (sha, fetched) in sorted(want.items()):
        now = have.get(dst)
        if not dst.startswith("refs/heads/"):
            if now == sha:
                continue
            if not fnmatch.fnmatchcase(dst, RELEASE_TAGS):
                pushes[dst] = [f"+{fetched}:{dst}"]
            elif now:
                errors.append(f"{dst[len('refs/tags/'):]}: its source moved this release tag, from "
                              f"{now[:12]} to {sha[:12]}. Left as it was; decide by hand what to "
                              "do (packaging/README.md, \"Mirrors\").")
            else:
                pushes[dst] = [f"{fetched}:{dst}"]
            continue
        branch = dst[len("refs/heads/"):]
        if branch in FAST_FORWARD:
            if now and not contains(sha, now, dst):
                errors.append(f"{branch}: its source rewrote its history ({now[:12]} is not in "
                              f"{sha[:12]}). Left as it was; decide by hand what to do "
                              "(packaging/README.md, \"Mirrors\").")
            elif now != sha:
                pushes[dst] = [f"{fetched}:{dst}"]
            continue
        record = RECORDS + branch
        recorded = have.get(record)
        if now and now != recorded and not (first_run and contains(sha, now, dst)):
            if now != sha:
                errors.append(f"{branch}: a source has this branch at {sha[:12]}, but ours is at "
                              f"{now[:12]}, which the mirror didn't push. Left as it was "
                              "(packaging/README.md, \"Mirrors\").")
            continue
        if now != sha or recorded != sha:
            pushes[dst] = [f"--force-with-lease={dst}:{now or ''}",
                           f"--force-with-lease={record}:{recorded or ''}",
                           f"{fetched}:{dst}", f"{fetched}:{record}"]
    return pushes, errors


def push(*args: str) -> bool:
    options = [a for a in args if a.startswith("--")]
    specs = [a for a in args if not a.startswith("--")]
    return run("git", "push", "--atomic", *options, "origin", *specs, check=False).returncode == 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="fetch and report, push nothing")
    args = ap.parse_args()

    want, warnings, errors = wanted()
    have = refs("git", "ls-remote", "origin", "refs/heads/*", "refs/tags/*", f"{RECORDS}*")
    pushes, refused = plan(want, have)
    errors += refused
    print(f"{len(want)} mirrored refs; {len(pushes)} to create or update")
    for dst in pushes:
        old, new = have.get(dst), want[dst][0]
        print(f"  {dst}: {old[:12] if old else '(new)'} -> {new[:12]}"
              + (" (only its record)" if old == new else ""))

    mirrored = ("refs/heads/dnsmasq-debian/kelley/", "refs/heads/dnsmasq-debian/debian/")
    gone = sorted(r for r in have if r.startswith(mirrored) and r not in want)
    if gone:
        print("Gone from their source, kept here:")
        for ref in gone:
            print(f"  {ref}")

    if not args.dry_run:
        todo = list(pushes)
        for i in range(0, len(todo), PUSH_BATCH):
            batch = todo[i:i + PUSH_BATCH]
            if push(*(arg for dst in batch for arg in pushes[dst])):
                continue
            # One bad ref fails the whole batch: retry them one by one.
            errors += [f"{dst} wasn't pushed: see the log" for dst in batch
                       if not push(*pushes[dst])]

    for w in warnings:
        print(f"::warning::{w}", flush=True)
    for e in errors:
        print(f"::error::{e}", flush=True)
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
