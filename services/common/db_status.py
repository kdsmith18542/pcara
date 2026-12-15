"""Monotonic, terminal-safe analysis-job status updates shared by all workers."""

from __future__ import annotations

from datetime import datetime, timezone

TERMINAL_STATUSES = frozenset({"completed", "failed"})


def apply_job_status(
    job,
    status: str,
    progress: int | None = None,
    results: dict | None = None,
    error_message: str | None = None,
) -> bool:
    """Mutate a job row without regressing terminal state or progress.

    Returns True when the row was changed. Repeated completion notifications
    are idempotent and cannot overwrite a completed job with a late worker's
    running/failed update.
    """

    if job is None:
        return False
    current = getattr(job, "status", None)
    if current in TERMINAL_STATUSES:
        return False
    if status == "running":
        current_progress = int(getattr(job, "progress", 0) or 0)
        next_progress = current_progress if progress is None else max(current_progress, int(progress))
        progress = min(100, next_progress)
    job.status = status
    if progress is not None:
        job.progress = min(100, max(0, int(progress)))
    if results is not None:
        job.results = results
    if error_message is not None:
        job.error_message = error_message
    if status in TERMINAL_STATUSES:
        job.completed_at = datetime.now(timezone.utc)
    return True
