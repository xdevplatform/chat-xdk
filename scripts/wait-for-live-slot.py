#!/usr/bin/env python3
"""Serialize live X API regression jobs per binding across workflow runs without cancelling queued PRs.

GitHub Actions concurrency groups hold at most one running and one pending job, so a
repo-wide `live-api-<binding>` group auto-cancels pending PRs whenever 3+ runs overlap.
Instead, `regression.yml` scopes `concurrency` per PR/ref and runs this FIFO waiter
before executing the live suite for a binding.

Invariants:
- Mutual exclusion: any other run whose `live X API (<binding>)` job has already finished
  the `WAIT_STEP_NAME` step and is still in progress holds the slot, so we always wait.
- Deadlock-freedom: among runs still waiting in `WAIT_STEP_NAME` (or not yet started),
  only runs with a strictly smaller numeric `run_id` take precedence.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

WAIT_STEP_NAME = "Wait for live API slot"


def _api_get(url: str, token: str) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "chat-xdk-regression-slot-waiter",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _job_blocks_us(job: dict[str, Any], other_run_id: int, self_run_id: int) -> str | None:
    status = job.get("status")
    if status == "completed":
        return None
    steps = job.get("steps") or []
    wait_step = next((s for s in steps if s.get("name") == WAIT_STEP_NAME), None)
    if wait_step is not None and wait_step.get("status") == "completed":
        return f"run {other_run_id} holds live slot (job {job.get('id')})"
    if other_run_id < self_run_id:
        return f"older run {other_run_id} is ahead in queue (job {job.get('id')}, status={status})"
    return None


def find_blocker(
    runs: list[dict[str, Any]],
    jobs_by_run: dict[int, list[dict[str, Any]]],
    self_run_id: int,
    job_name: str,
) -> str | None:
    for run in sorted(runs, key=lambda r: int(r["id"])):
        other_id = int(run["id"])
        if other_id == self_run_id:
            continue
        for job in jobs_by_run.get(other_id, []):
            if job.get("name") != job_name:
                continue
            reason = _job_blocks_us(job, other_id, self_run_id)
            if reason is not None:
                return reason
    return None


def _self_test() -> int:
    job_name = "live X API (php)"

    # Active holder with higher run_id still blocks an older run (mutual exclusion).
    runs = [{"id": 200}, {"id": 100}]
    jobs = {
        200: [
            {
                "id": 2,
                "name": job_name,
                "status": "in_progress",
                "steps": [{"name": WAIT_STEP_NAME, "status": "completed"}],
            }
        ],
    }
    assert find_blocker(runs, jobs, 100, job_name) is not None

    # Among two waiters, smaller run_id proceeds and larger run_id waits (deadlock-free).
    wait_jobs = {
        100: [
            {
                "id": 1,
                "name": job_name,
                "status": "in_progress",
                "steps": [{"name": WAIT_STEP_NAME, "status": "in_progress"}],
            }
        ],
        200: [
            {
                "id": 2,
                "name": job_name,
                "status": "in_progress",
                "steps": [{"name": WAIT_STEP_NAME, "status": "in_progress"}],
            }
        ],
    }
    assert find_blocker(runs, wait_jobs, 100, job_name) is None
    assert find_blocker(runs, wait_jobs, 200, job_name) is not None

    # Completed jobs and other bindings never block.
    done_jobs = {
        100: [
            {"id": 1, "name": job_name, "status": "completed", "steps": []},
            {"id": 3, "name": "live X API (go)", "status": "in_progress", "steps": [{"name": WAIT_STEP_NAME, "status": "completed"}]},
        ],
    }
    assert find_blocker(runs, done_jobs, 200, job_name) is None

    print("wait-for-live-slot self-test passed")
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return _self_test()

    binding = os.environ["CHAT_XDK_LIVE_BINDING"]
    repo = os.environ["GITHUB_REPOSITORY"]
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    token = os.environ["GITHUB_TOKEN"]
    self_run_id = int(os.environ["GITHUB_RUN_ID"])
    workflow_file = os.environ.get("CHAT_XDK_REGRESSION_WORKFLOW", "regression.yml")
    poll_s = float(os.environ.get("CHAT_XDK_LIVE_SLOT_POLL_S", "15"))
    timeout_s = float(os.environ.get("CHAT_XDK_LIVE_SLOT_TIMEOUT_S", "1500"))

    job_name = f"live X API ({binding})"
    deadline = time.monotonic() + timeout_s

    while True:
        try:
            runs_url = (
                f"{api_url}/repos/{repo}/actions/workflows/{workflow_file}/runs"
                "?status=in_progress&per_page=50"
            )
            runs = _api_get(runs_url, token).get("workflow_runs", [])
            jobs_by_run: dict[int, list[dict[str, Any]]] = {}
            for run in runs:
                rid = int(run["id"])
                if rid == self_run_id:
                    continue
                jobs_url = f"{api_url}/repos/{repo}/actions/runs/{rid}/jobs?per_page=100"
                jobs_by_run[rid] = _api_get(jobs_url, token).get("jobs", [])
            blocker = find_blocker(runs, jobs_by_run, self_run_id, job_name)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            blocker = f"transient GitHub API error: {exc}"

        if blocker is None:
            print(f"Acquired live API slot for {binding} (run {self_run_id}).", flush=True)
            return 0

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print(
                f"Timed out after {int(timeout_s)}s waiting for live API slot for {binding}: {blocker}",
                file=sys.stderr,
                flush=True,
            )
            return 1

        print(f"Waiting for live API slot for {binding}: {blocker}", flush=True)
        time.sleep(min(poll_s, remaining))


if __name__ == "__main__":
    raise SystemExit(main())
