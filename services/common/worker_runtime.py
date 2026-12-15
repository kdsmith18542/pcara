"""Redis consumer loop with processing-list recovery, retries and a DLQ."""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable

from common.job_coordination import dlq_name, processing_queue_name
from common.repo_clone import redact_text

logger = logging.getLogger(__name__)


def _decode(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def recover_processing(redis_client: Any, queue: str) -> int:
    """Move unacknowledged messages back to the work queue on worker startup."""
    processing = processing_queue_name(queue)
    recovered = 0
    while True:
        moved = redis_client.rpoplpush(processing, queue)
        if not moved:
            break
        recovered += 1
    return recovered


def run_consumer(
    redis_client: Any,
    queue: str,
    handler: Callable[[dict[str, Any]], None],
    db_client: Any = None,
    *,
    poll_timeout: int = 10,
    max_attempts: int = 3,
    retry_delay_seconds: float = 1.0,
) -> None:
    """Consume `queue` using BRPOPLPUSH so an in-flight job is never lost.

    A handler failure requeues the message with an incremented attempt count;
    after `max_attempts` the message is moved to `<queue>:dlq` and the job is
    marked failed (unless it was already finalized). Redis outages are logged
    with credentials redacted and retried after a short delay.
    """

    processing = processing_queue_name(queue)
    dead_letter = dlq_name(queue)
    try:
        recovered = recover_processing(redis_client, queue)
        if recovered:
            logger.info("Recovered %s in-flight message(s) for %s", recovered, queue)
    except Exception as exc:
        logger.warning("Could not recover processing queue %s: %s", queue, redact_text(exc))

    while True:
        try:
            raw = redis_client.brpoplpush(queue, processing, timeout=poll_timeout)
        except KeyboardInterrupt:
            logger.info("Worker consumer for %s shutting down...", queue)
            return
        except Exception as exc:
            logger.error("Redis error on %s: %s", queue, redact_text(exc))
            time.sleep(retry_delay_seconds)
            continue
        if not raw:
            continue
        raw_text = _decode(raw)
        try:
            job_info = json.loads(raw_text)
        except (TypeError, json.JSONDecodeError) as exc:
            logger.error("Discarding malformed job message from %s: %s", queue, redact_text(exc))
            redis_client.lrem(processing, 1, raw)
            redis_client.lpush(dead_letter, raw)
            continue

        try:
            handler(job_info)
            redis_client.lrem(processing, 1, raw)
        except KeyboardInterrupt:
            logger.info("Worker interrupted while processing %s; message retained in %s", queue, processing)
            return
        except Exception as exc:
            error_text = redact_text(exc)
            attempts = int(job_info.get("attempts", 0)) + 1
            job_id = job_info.get("job_id")
            redis_client.lrem(processing, 1, raw)
            if attempts >= max_attempts:
                job_info["attempts"] = attempts
                job_info["error"] = error_text
                redis_client.lpush(dead_letter, json.dumps(job_info, sort_keys=True))
                logger.error(
                    "Job %s component %s failed after %s attempts; moved to %s: %s",
                    job_id,
                    job_info.get("component"),
                    attempts,
                    dead_letter,
                    error_text,
                )
                if db_client is not None and job_id is not None:
                    try:
                        db_client.update_job_status(int(job_id), "failed", error_message=error_text)
                    except Exception as db_exc:
                        logger.error("Could not mark job %s failed: %s", job_id, redact_text(db_exc))
            else:
                job_info["attempts"] = attempts
                redis_client.lpush(queue, json.dumps(job_info, sort_keys=True))
                logger.warning(
                    "Job %s component %s attempt %s/%s failed; requeued: %s",
                    job_id,
                    job_info.get("component"),
                    attempts,
                    max_attempts,
                    error_text,
                )
