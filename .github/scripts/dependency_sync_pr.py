"""Validate dependency synchronization requests before checking out PR code."""

import json
import os
from pathlib import Path
import re
import subprocess


def require(condition, message):
    if not condition:
        raise ValueError(message)


def requested_pr(event_name, event, repository):
    if event_name == "workflow_dispatch":
        value = event.get("inputs", {}).get("pull-request", "")
        require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value), "invalid PR number")
        return int(value), None
    require(event_name == "workflow_run", "unsupported synchronization event")
    run = event["workflow_run"]
    require(run["event"] == "pull_request", "only PR checks can trigger automatic synchronization")
    require(run["status"] == "completed" and run["conclusion"] in ("success", "failure"), "check has not completed normally")
    require(run["path"] == ".github/workflows/dependency-check.yml", "unexpected triggering workflow")
    require(run["actor"]["login"] == "dependabot[bot]", "check was not started by Dependabot")
    require(run["head_repository"]["full_name"] == repository, "fork checks are not supported")
    require(re.fullmatch(r"[0-9a-f]{40}", run["head_sha"]), "invalid triggering commit")
    prs = run["pull_requests"]
    require(len(prs) == 1, "check must identify exactly one PR; use manual dispatch otherwise")
    number = prs[0]["number"]
    require(type(number) is int and number > 0, "invalid associated PR number")
    return number, run["head_sha"]


def validate_pr(pr, repository, default_branch, expected_head=None):
    require(pr["state"] == "open", "PR must be open")
    require(pr["user"]["login"] == "dependabot[bot]", "synchronization is limited to Dependabot PRs")
    require(pr["head"]["repo"]["full_name"] == pr["base"]["repo"]["full_name"] == repository,
            "fork PRs are not supported")
    require(pr["base"]["ref"] == default_branch, "PR must target the default branch")
    branch, head = pr["head"]["ref"], pr["head"]["sha"]
    require(branch != default_branch and not any(c.isspace() for c in branch), "invalid PR branch")
    valid_ref = subprocess.run(["git", "check-ref-format", "--branch", branch], capture_output=True)
    require(valid_ref.returncode == 0, "invalid PR branch")
    require(re.fullmatch(r"[0-9a-f]{40}", head), "invalid PR commit")
    require(expected_head is None or head == expected_head, "PR changed since the triggering check")
    return branch, head


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    repository = os.environ["GITHUB_REPOSITORY"]
    number, expected_head = requested_pr(os.environ["GITHUB_EVENT_NAME"], event, repository)
    pr = json.loads(subprocess.check_output(["gh", "api", f"repos/{repository}/pulls/{number}"]))
    branch, head = validate_pr(pr, repository, os.environ["DEFAULT_BRANCH"], expected_head)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"number={number}\nbranch={branch}\nhead={head}\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
