"""Unit tests for V1-02 fan-out, aggregation, retry/DLQ and Redis rollback."""

from __future__ import annotations

import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "services") not in sys.path:
    sys.path.insert(0, str(ROOT / "services"))

from common.db_status import apply_job_status  # noqa: E402
from common.job_coordination import (  # noqa: E402
    AnalysisQueueUnavailable,
    POLYGLOT_QUEUE,
    UnsupportedLanguageError,
    canonicalize_languages,
    complete_component,
    dispatch_job,
    dlq_name,
    job_key,
    processing_queue_name,
    queue_name,
)
from common.worker_runtime import recover_processing, run_consumer  # noqa: E402


class FakePipeline:
    def __init__(self, redis_client):
        self.redis_client = redis_client
        self.commands = []

    def __getattr__(self, name):
        def record(*args, **kwargs):
            self.commands.append((name, args, kwargs))

        return record

    def execute(self):
        if self.redis_client.fail_commands:
            raise RuntimeError("redis unavailable https://user:secret@redis.example")
        results = []
        for name, args, kwargs in self.commands:
            results.append(getattr(self.redis_client, name)(*args, **kwargs))
        self.commands.clear()
        return results


class FakeRedis:
    def __init__(self):
        self.lists = {}
        self.sets = {}
        self.hashes = {}
        self.kv = {}
        self.fail_commands = False
        self.empty_raises_keyboard = True

    def pipeline(self, transaction=True):
        return FakePipeline(self)

    def delete(self, *keys):
        removed = 0
        for key in keys:
            for store in (self.lists, self.sets, self.hashes, self.kv):
                if key in store:
                    del store[key]
                    removed += 1
        return removed

    def sadd(self, key, *members):
        target = self.sets.setdefault(key, set())
        before = len(target)
        target.update(str(member) for member in members)
        return len(target) - before

    def smembers(self, key):
        return set(self.sets.get(key, set()))

    def expire(self, key, seconds):
        return 1 if key in self.sets or key in self.kv or key in self.hashes else 0

    def lpush(self, key, *values):
        target = self.lists.setdefault(key, [])
        for value in values:
            target.insert(0, value)
        return len(target)

    def lrem(self, key, count, value):
        target = self.lists.get(key, [])
        removed = 0
        while value in target and (count == 0 or removed < count):
            target.remove(value)
            removed += 1
        return removed

    def rpoplpush(self, source, destination):
        src = self.lists.get(source, [])
        if not src:
            return None
        value = src.pop()
        self.lists.setdefault(destination, []).insert(0, value)
        return value

    def brpoplpush(self, source, destination, timeout=0):
        value = self.rpoplpush(source, destination)
        if value is None and self.empty_raises_keyboard:
            raise KeyboardInterrupt()
        return value

    def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = value
        return 1

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True


class FakeDbClient:
    def __init__(self, job_id=None):
        self.job = SimpleNamespace(
            id=job_id,
            status="pending",
            progress=0,
            results=None,
            error_message=None,
            completed_at=None,
        )

    def update_job_status(self, job_id, status, progress=None, results=None, error_message=None):
        if job_id != self.job.id:
            return
        apply_job_status(self.job, status, progress, results, error_message)


class FakeSession:
    def __init__(self, store):
        self.store = store

    def add(self, obj):
        self.store["added"].append(obj)

    def commit(self):
        self.store["commits"] += 1
        for obj in self.store["added"]:
            if getattr(obj, "id", None) is None:
                self.store["next_id"] += 1
                obj.id = self.store["next_id"]
            self.store["jobs"][obj.id] = obj
        self.store["added"].clear()

    def refresh(self, obj):
        pass

    def delete(self, obj):
        self.store["jobs"].pop(getattr(obj, "id", None), None)
        self.store["deleted"].append(obj)

    def rollback(self):
        self.store["rollbacks"] += 1


class FakeAnalysisJob:
    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)
        self.id = None
        self.error_message = None
        self.completed_at = None


class FakeRepository:
    def __init__(self, id=7, url="https://github.com/example/demo"):
        self.id = id
        self.url = url


def load_analysis_module(redis_client, session_store):
    redis_module = types.ModuleType("redis")
    redis_module.from_url = lambda url: redis_client
    models_module = types.ModuleType("models")
    models_module.AnalysisJob = FakeAnalysisJob
    models_module.Repository = FakeRepository
    database_module = types.ModuleType("database")
    database_module.SessionLocal = lambda: FakeSession(session_store)
    previous = {name: sys.modules.get(name) for name in ("redis", "models", "database")}
    sys.modules["redis"] = redis_module
    sys.modules["models"] = models_module
    sys.modules["database"] = database_module
    spec = importlib.util.spec_from_file_location(
        "pcara_test_analysis", ROOT / "services" / "api-gateway" / "analysis.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, previous


def restore_modules(previous):
    for name, value in previous.items():
        if value is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = value


class JobLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.redis = FakeRedis()

    def test_canonicalize_languages_maps_aliases_and_rejects_unsupported(self):
        self.assertEqual(
            canonicalize_languages(["py", "TS", "javascript", "c#"]),
            ["python", "javascript", "csharp"],
        )
        with self.assertRaises(UnsupportedLanguageError):
            canonicalize_languages(["rust"])
        with self.assertRaises(UnsupportedLanguageError):
            canonicalize_languages([])

    def test_dispatch_fans_out_per_language_and_never_to_shared_queue(self):
        canonical = dispatch_job(
            self.redis,
            job_id=11,
            repository_id=3,
            repository_url="https://github.com/example/demo",
            languages=["python", "typescript"],
            analysis_types=["syntax_analysis"],
        )
        self.assertEqual(canonical, ["python", "javascript"])
        self.assertEqual(
            self.redis.smembers(job_key(11, "expected")),
            {"python", "javascript", "polyglot"},
        )
        self.assertEqual(len(self.redis.lists[queue_name("python")]), 1)
        self.assertEqual(len(self.redis.lists[queue_name("javascript")]), 1)
        self.assertEqual(len(self.redis.lists[POLYGLOT_QUEUE]), 1)
        self.assertNotIn("analysis_queue", self.redis.lists)
        python_message = json.loads(self.redis.lists[queue_name("python")][0])
        self.assertEqual(python_message["component"], "python")
        self.assertEqual(python_message["repository_url"], "https://github.com/example/demo.git")
        self.assertEqual(python_message["attempts"], 0)
        self.assertNotIn("javascript", self.redis.lists.get("analysis_queue:python", []))

    def test_dispatch_rejects_credentials_before_queueing(self):
        with self.assertRaises(Exception):
            dispatch_job(
                self.redis,
                job_id=12,
                repository_id=3,
                repository_url="https://user:secret@github.com/example/demo",
                languages=["python"],
                analysis_types=["syntax_analysis"],
            )
        self.assertEqual(self.redis.lists, {})

    def test_completion_aggregates_once_and_is_idempotent(self):
        dispatch_job(
            self.redis,
            job_id=21,
            repository_id=3,
            repository_url="https://github.com/example/demo",
            languages=["python", "javascript"],
            analysis_types=["syntax_analysis"],
        )
        db = FakeDbClient(21)
        status = complete_component(
            self.redis, db, job_id=21, component="python", results={"files_analyzed": 2}
        )
        self.assertEqual(status, "running")
        self.assertEqual(db.job.status, "running")
        self.assertLess(db.job.progress, 100)
        progress_after_first = db.job.progress

        self.assertEqual(
            complete_component(
                self.redis, db, job_id=21, component="python", results={"files_analyzed": 2}
            ),
            "running",
        )
        self.assertEqual(db.job.progress, progress_after_first)

        self.assertEqual(
            complete_component(
                self.redis, db, job_id=21, component="javascript", results={"files_analyzed": 3}
            ),
            "running",
        )
        self.assertIsNone(db.job.completed_at)

        self.assertEqual(
            complete_component(
                self.redis,
                db,
                job_id=21,
                component="polyglot",
                results={"cross_language_dependencies": {}},
            ),
            "completed",
        )
        self.assertEqual(db.job.status, "completed")
        self.assertEqual(db.job.progress, 100)
        self.assertIsNotNone(db.job.completed_at)
        self.assertEqual(db.job.results["languages"], ["python", "javascript"])
        self.assertEqual(db.job.results["files_analyzed"], 5)
        self.assertIn("polyglot", db.job.results["components"])
        completed_at = db.job.completed_at
        aggregate = db.job.results

        # Late duplicate completion must not regress or rewrite the job.
        self.assertEqual(
            complete_component(
                self.redis, db, job_id=21, component="python", results={"files_analyzed": 99}
            ),
            "completed",
        )
        self.assertEqual(db.job.status, "completed")
        self.assertEqual(db.job.results, aggregate)
        self.assertEqual(db.job.completed_at, completed_at)

    def test_single_language_completion_preserves_worker_result_shape(self):
        dispatch_job(
            self.redis,
            job_id=22,
            repository_id=3,
            repository_url="https://github.com/example/demo",
            languages=["python"],
            analysis_types=["syntax_analysis"],
        )
        db = FakeDbClient(22)
        result = {"language": "python", "files_analyzed": 4, "analysis_results": {}}
        self.assertEqual(
            complete_component(self.redis, db, job_id=22, component="python", results=result),
            "completed",
        )
        self.assertEqual(db.job.results, result)
        self.assertEqual(db.job.status, "completed")

    def test_db_status_is_terminal_safe_and_progress_is_monotonic(self):
        job = SimpleNamespace(status="pending", progress=0, results=None, error_message=None, completed_at=None)
        self.assertTrue(apply_job_status(job, "running", 30))
        self.assertEqual(job.progress, 30)
        self.assertTrue(apply_job_status(job, "running", 10))
        self.assertEqual(job.progress, 30)
        self.assertTrue(apply_job_status(job, "completed", 100, {"ok": True}))
        self.assertFalse(apply_job_status(job, "running", 40))
        self.assertFalse(apply_job_status(job, "failed", error_message="late"))
        self.assertEqual(job.status, "completed")
        self.assertEqual(job.progress, 100)
        self.assertEqual(job.results, {"ok": True})

    def test_analysis_service_rolls_back_job_when_redis_dispatch_fails(self):
        self.redis.fail_commands = True
        store = {"jobs": {}, "added": [], "deleted": [], "commits": 0, "rollbacks": 0, "next_id": 40}
        analysis_module, previous = load_analysis_module(self.redis, store)
        try:
            service = analysis_module.AnalysisService(redis_client=self.redis)
            with self.assertRaises(AnalysisQueueUnavailable) as raised:
                service.start_analysis(
                    repository=FakeRepository(),
                    languages=["python"],
                    analysis_types=["syntax_analysis"],
                    db=FakeSession(store),
                )
            self.assertNotIn("secret", str(raised.exception))
            self.assertEqual(store["jobs"], {})
            self.assertEqual(len(store["deleted"]), 1)
            self.assertEqual(self.redis.lists, {})
        finally:
            restore_modules(previous)

    def test_analysis_service_creates_and_dispatches_canonical_job(self):
        store = {"jobs": {}, "added": [], "deleted": [], "commits": 0, "rollbacks": 0, "next_id": 40}
        analysis_module, previous = load_analysis_module(self.redis, store)
        try:
            service = analysis_module.AnalysisService(redis_client=self.redis)
            job = service.start_analysis(
                repository=FakeRepository(),
                languages=["js", "python"],
                analysis_types=["syntax_analysis"],
                db=FakeSession(store),
            )
            self.assertEqual(job.id, 41)
            self.assertEqual(job.languages, ["javascript", "python"])
            self.assertIn(41, store["jobs"])
            self.assertEqual(len(self.redis.lists[queue_name("javascript")]), 1)
            self.assertEqual(len(self.redis.lists[queue_name("python")]), 1)
            self.assertEqual(len(self.redis.lists[POLYGLOT_QUEUE]), 1)
        finally:
            restore_modules(previous)

    def test_worker_retries_then_dead_letters_with_redacted_error(self):
        db = FakeDbClient(31)
        message = json.dumps(
            {
                "job_id": 31,
                "component": "python",
                "repository_url": "https://github.com/example/demo.git",
                "languages": ["python"],
                "analysis_types": ["syntax_analysis"],
                "attempts": 0,
            }
        )
        self.redis.lpush(queue_name("python"), message)

        def failing_handler(job_info):
            raise RuntimeError(
                "clone failed for https://user:topsecret@github.com/x/y.git?token=abc123"
            )

        run_consumer(
            self.redis,
            queue_name("python"),
            failing_handler,
            db,
            max_attempts=3,
            retry_delay_seconds=0,
        )
        self.assertEqual(self.redis.lists[queue_name("python")], [])
        self.assertEqual(self.redis.lists[processing_queue_name(queue_name("python"))], [])
        dlq = self.redis.lists[dlq_name(queue_name("python"))]
        self.assertEqual(len(dlq), 1)
        dead = json.loads(dlq[0])
        self.assertEqual(dead["attempts"], 3)
        self.assertNotIn("topsecret", dead["error"])
        self.assertNotIn("abc123", dead["error"])
        self.assertEqual(db.job.status, "failed")
        self.assertNotIn("topsecret", db.job.error_message)

    def test_recover_processing_requeues_inflight_messages(self):
        processing = processing_queue_name(queue_name("python"))
        self.redis.lpush(processing, "inflight-message")
        recovered = recover_processing(self.redis, queue_name("python"))
        self.assertEqual(recovered, 1)
        self.assertEqual(self.redis.lists[processing], [])
        self.assertIn("inflight-message", self.redis.lists[queue_name("python")])


if __name__ == "__main__":
    unittest.main()
