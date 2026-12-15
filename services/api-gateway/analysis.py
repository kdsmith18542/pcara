import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import redis

SERVICES_DIR = Path(__file__).resolve().parents[1]
if str(SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICES_DIR))

from common.db_status import apply_job_status
from common.job_coordination import canonicalize_languages, dispatch_job
from database import SessionLocal
from models import AnalysisJob, Repository


class AnalysisService:
    def __init__(self, redis_client=None):
        self.redis_client = redis_client or redis.from_url(
            os.getenv("REDIS_URL", "redis://redis:6379")
        )

    def start_analysis(
        self,
        repository: Repository,
        languages: List[str],
        analysis_types: List[str],
        db: SessionLocal,
    ) -> AnalysisJob:
        """Create a job, fan out one queue message per language, and roll back on Redis failure."""
        canonical = canonicalize_languages(languages)
        if not analysis_types:
            raise ValueError("at least one analysis type is required")

        job = AnalysisJob(
            repository_id=repository.id,
            status="pending",
            languages=canonical,
            analysis_types=list(analysis_types),
            started_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.commit()
        db.refresh(job)

        try:
            dispatch_job(
                self.redis_client,
                job_id=job.id,
                repository_id=repository.id,
                repository_url=repository.url,
                languages=canonical,
                analysis_types=list(analysis_types),
            )
        except Exception:
            # No worker can observe the job until dispatch succeeds. Roll back
            # the row so a Redis outage cannot leave a permanently pending job.
            try:
                db.delete(job)
                db.commit()
            except Exception:
                db.rollback()
            raise
        return job

    def update_job_status(
        self, job_id: int, status: str, progress: int = None, results: dict = None
    ):
        """Update job status without regressing terminal state or progress."""
        db = SessionLocal()
        try:
            job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if apply_job_status(job, status, progress, results):
                db.commit()
        finally:
            db.close()

    def get_job_status(self, job_id: int) -> dict:
        """Get current job status"""
        db = SessionLocal()
        try:
            job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if job:
                return {
                    "job_id": job.id,
                    "status": job.status,
                    "progress": job.progress,
                    "started_at": job.started_at,
                    "completed_at": job.completed_at,
                    "results": job.results,
                }
            return None
        finally:
            db.close()
