"""Per-language job fan-out, fan-in and queue naming for the legacy v1 stack."""

from __future__ import annotations

import json
from typing import Any, Iterable

from common.repo_clone import redact_text, validate_clone_url

SUPPORTED_LANGUAGES = ("python", "javascript", "csharp")
_LANGUAGE_ALIASES = {
    "python": "python",
    "py": "python",
    "javascript": "javascript",
    "js": "javascript",
    "typescript": "javascript",
    "ts": "javascript",
    "csharp": "csharp",
    "c#": "csharp",
}
POLYGLOT_QUEUE = "polyglot_analysis_queue"
JOB_KEY_TTL_SECONDS = 86400


class UnsupportedLanguageError(ValueError):
    """Raised when an analysis request contains no supported language."""


class AnalysisQueueUnavailable(RuntimeError):
    """Raised when Redis cannot accept a newly created analysis job."""


def canonicalize_languages(languages: Iterable[str]) -> list[str]:
    canonical: list[str] = []
    for raw_language in languages or []:
        key = str(raw_language).strip().lower()
        mapped = _LANGUAGE_ALIASES.get(key)
        if mapped is None:
            raise UnsupportedLanguageError(
                f"unsupported legacy language '{raw_language}'; supported: "
                + ", ".join(SUPPORTED_LANGUAGES)
            )
        if mapped not in canonical:
            canonical.append(mapped)
    if not canonical:
        raise UnsupportedLanguageError("at least one supported language is required")
    return canonical


def queue_name(language: str) -> str:
    return f"analysis_queue:{language}"


def processing_queue_name(queue: str) -> str:
    return f"{queue}:processing"


def dlq_name(queue: str) -> str:
    return f"{queue}:dlq"


def job_key(job_id: int, suffix: str) -> str:
    return f"pcara:job:{job_id}:{suffix}"


def _decode(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _run_pipeline(redis_client: Any, commands: list[tuple[str, tuple[Any, ...]]]) -> None:
    if hasattr(redis_client, "pipeline"):
        pipeline = redis_client.pipeline(transaction=True)
        for name, args in commands:
            getattr(pipeline, name)(*args)
        pipeline.execute()
        return
    for name, args in commands:
        getattr(redis_client, name)(*args)


def dispatch_job(
    redis_client: Any,
    *,
    job_id: int,
    repository_id: int,
    repository_url: str,
    languages: Iterable[str],
    analysis_types: Iterable[str],
) -> list[str]:
    """Atomically register expected components and enqueue one message per worker.

    Returns the canonical language list. Any Redis failure raises
    AnalysisQueueUnavailable after best-effort cleanup of coordination keys.
    """

    canonical = canonicalize_languages(languages)
    normalized_url = validate_clone_url(repository_url)
    analysis_type_list = [str(item) for item in analysis_types]
    components = list(canonical)
    if len(canonical) > 1:
        components.append("polyglot")

    expected_key = job_key(job_id, "expected")
    done_key = job_key(job_id, "done")
    results_key = job_key(job_id, "results")
    finalized_key = job_key(job_id, "finalized")
    commands: list[tuple[str, tuple[Any, ...]]] = [
        ("delete", (expected_key, done_key, results_key, finalized_key)),
        ("sadd", (expected_key, *components)),
        ("expire", (expected_key, JOB_KEY_TTL_SECONDS)),
        ("expire", (done_key, JOB_KEY_TTL_SECONDS)),
        ("expire", (results_key, JOB_KEY_TTL_SECONDS)),
    ]
    for language in canonical:
        payload = {
            "job_id": int(job_id),
            "repository_id": int(repository_id),
            "repository_url": normalized_url,
            "languages": canonical,
            "analysis_types": analysis_type_list,
            "component": language,
            "attempts": 0,
        }
        commands.append(("lpush", (queue_name(language), json.dumps(payload, sort_keys=True))))
    if len(canonical) > 1:
        payload = {
            "job_id": int(job_id),
            "repository_id": int(repository_id),
            "repository_url": normalized_url,
            "languages": canonical,
            "component": "polyglot",
            "attempts": 0,
        }
        commands.append(("lpush", (POLYGLOT_QUEUE, json.dumps(payload, sort_keys=True))))

    try:
        _run_pipeline(redis_client, commands)
    except Exception as exc:
        try:
            redis_client.delete(expected_key, done_key, results_key, finalized_key)
        except Exception:
            pass
        raise AnalysisQueueUnavailable(redact_text(exc)) from exc
    return canonical


def _aggregate_results(components: list[str], results_by_component: dict[str, Any]) -> dict[str, Any]:
    languages = [component for component in components if component != "polyglot"]
    if len(languages) == 1 and "polyglot" not in results_by_component:
        single = results_by_component.get(languages[0], {})
        return single if isinstance(single, dict) else {"result": single}
    aggregate: dict[str, Any] = {
        "language": ",".join(languages),
        "languages": languages,
        "files_analyzed": 0,
        "components": results_by_component,
    }
    total_files = 0
    for component in languages:
        result = results_by_component.get(component, {})
        if isinstance(result, dict):
            try:
                total_files += int(result.get("files_analyzed", 0))
            except (TypeError, ValueError):
                pass
    aggregate["files_analyzed"] = total_files
    if "polyglot" in results_by_component:
        aggregate["polyglot"] = results_by_component["polyglot"]
    return aggregate


def complete_component(
    redis_client: Any,
    db_client: Any,
    *,
    job_id: int,
    component: str,
    results: dict[str, Any],
) -> str:
    """Record one worker component; finalize the job exactly once when complete."""

    expected_key = job_key(job_id, "expected")
    done_key = job_key(job_id, "done")
    results_key = job_key(job_id, "results")
    finalized_key = job_key(job_id, "finalized")
    expected = {_decode(item) for item in redis_client.smembers(expected_key)}
    if not expected:
        # Coordination metadata expired or job predates fan-out. Fall back to a
        # single-component completion so the job cannot hang forever.
        db_client.update_job_status(job_id, "completed", 100, results)
        return "completed"
    if component not in expected:
        raise ValueError(f"component '{component}' is not expected for job {job_id}")

    redis_client.hset(results_key, component, json.dumps(results, default=str))
    redis_client.expire(results_key, JOB_KEY_TTL_SECONDS)
    redis_client.sadd(done_key, component)
    redis_client.expire(done_key, JOB_KEY_TTL_SECONDS)
    done = {_decode(item) for item in redis_client.smembers(done_key)}

    if expected.issubset(done):
        if redis_client.set(finalized_key, "1", nx=True, ex=JOB_KEY_TTL_SECONDS):
            raw_results = redis_client.hgetall(results_key)
            results_by_component: dict[str, Any] = {}
            for raw_component, raw_value in raw_results.items():
                name = _decode(raw_component)
                value = _decode(raw_value)
                try:
                    results_by_component[name] = json.loads(value)
                except (TypeError, json.JSONDecodeError):
                    results_by_component[name] = {"result": value}
            ordered = [name for name in ("python", "javascript", "csharp", "polyglot") if name in expected]
            ordered.extend(sorted(expected - set(ordered)))
            aggregate = _aggregate_results(ordered, results_by_component)
            db_client.update_job_status(job_id, "completed", 100, aggregate)
        return "completed"

    expected_count = len(expected)
    progress = 10 + int(70 * len(done & expected) / expected_count)
    db_client.update_job_status(job_id, "running", progress)
    return "running"
