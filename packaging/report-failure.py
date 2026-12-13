#!/usr/bin/env python3
"""Make a failing sync visible: a draft pull request, open while it fails.

A scheduled run that fails turns red in the Actions tab, where nobody
looks. The last job of sync-upstream.yml and mirror-upstreams.yml runs
this, whatever the jobs before it did:

- they failed: open a draft pull request "<workflow> is failing", assigned
  to the repository's owner, who GitHub then notifies. While it stays
  open, each further failure is a comment on it.
- they succeeded: if that pull request is open, say so and close it.

A pull request and not an issue, because this repository is a fork with
issues turned off. Its branch, `sync/failed-<workflow>`, is one empty
commit on the base branch: there is nothing in it to merge.

It can't report a schedule that GitHub stopped running, or its own
failure: then the run is only red.

Needs git and gh (GH_TOKEN, GH_REPO), in a checkout of this repository.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def run(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout.strip():
        print(r.stdout.rstrip())
    if r.stderr.strip():
        print(r.stderr.rstrip(), file=sys.stderr)
    if check and r.returncode != 0:
        print(f"::error::{cmd[0]} {cmd[1]} exited {r.returncode}", flush=True)
        sys.exit(1)
    return r


def out(*cmd: str) -> str:
    return run(*cmd).stdout.strip()


def errors(repo: str, run_id: str) -> str:
    """The failed jobs and their ::error:: messages, as a Markdown list."""
    jobs = json.loads(out("gh", "api", f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"))["jobs"]
    lines = []
    for job in jobs:
        if job["conclusion"] in (None, "success", "skipped"):
            continue
        lines.append(f"- [{job['name']}]({job['html_url']}): {job['conclusion']}")
        r = run("gh", "api", f"repos/{repo}/check-runs/{job['id']}/annotations", check=False)
        if r.returncode == 0:
            lines += [f"  - {a['message'].splitlines()[0]}" for a in json.loads(r.stdout)
                      if a["annotation_level"] == "failure" and a["message"].strip()]
    return "\n".join(lines) or "- no job says why: see the run"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--result", required=True,
                    help="the watched jobs' needs.<job>.result; anything but success is a failure")
    ap.add_argument("--base", default="packaging", help="the pull request's base branch")
    args = ap.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    owner = os.environ["GITHUB_REPOSITORY_OWNER"]
    workflow = os.environ["GITHUB_WORKFLOW"]
    run_id = os.environ["GITHUB_RUN_ID"]
    run_url = f"{os.environ['GITHUB_SERVER_URL']}/{repo}/actions/runs/{run_id}"
    branch = f"sync/failed-{workflow.lower().replace(' ', '-')}"

    # --head matches the name alone, so also a fork's branch of that name: not ours.
    prs = [pr for pr in json.loads(out("gh", "pr", "list", "--repo", repo, "--head", branch,
                                       "--state", "open", "--limit", "1000",
                                       "--json", "number,isCrossRepository"))
           if not pr["isCrossRepository"]]
    if args.result == "success":
        for pr in prs:
            run("gh", "pr", "close", str(pr["number"]), "--repo", repo, "--comment",
                f"{workflow} works again: {run_url}")
            run("git", "push", "origin", "--delete", branch)
        return

    what = f"[This run]({run_url}) of {workflow} failed ({args.result}):\n\n{errors(repo, run_id)}\n"
    if prs:
        run("gh", "pr", "comment", str(prs[0]["number"]), "--repo", repo, "--body", what)
        return
    # A pull request closed by hand leaves its branch behind: use it again.
    if not out("git", "ls-remote", "--heads", "origin", f"refs/heads/{branch}"):
        run("git", "fetch", "--depth=1", "origin", f"refs/heads/{args.base}")
        base = out("git", "rev-parse", "FETCH_HEAD")
        commit = out("git", "commit-tree", f"{base}^{{tree}}", "-p", base, "-m",
                     f"{workflow} is failing\n\n{run_url}\n\nAn empty commit, for a pull request that says so.")
        run("git", "push", "origin", f"{commit}:refs/heads/{branch}")
    body = (f"{what}\nUntil this is fixed, new upstream versions, security fixes included, don't "
            f"reach this repository.\n\nOpened by `packaging/report-failure.py`, as a pull request "
            f"because issues are turned off here. There is nothing to merge: it closes itself "
            f"when {workflow} next succeeds.\n")
    run("gh", "pr", "create", "--repo", repo, "--draft", "--assignee", owner, "--head", branch,
        "--base", args.base, "--title", f"{workflow} is failing", "--body", body)


if __name__ == "__main__":
    main()
