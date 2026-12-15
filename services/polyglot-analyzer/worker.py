import logging
import os
import sys
from pathlib import Path

import redis

SERVICES_DIR = Path(__file__).resolve().parents[1]
if str(SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICES_DIR))

from common.job_coordination import POLYGLOT_QUEUE, complete_component
from common.repo_clone import cleanup_repository, clone_repository, redact_text
from common.worker_runtime import run_consumer
from database_client import DatabaseClient
from polyglot_analyzer import PolyglotAnalyzer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class PolyglotAnalysisWorker:
    def __init__(self):
        self.redis_client = redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379"))
        self.db_client = DatabaseClient()
        self.analyzer = PolyglotAnalyzer()
        self.temp_dir = os.getenv("PCARA_REPO_TMP_DIR", "/tmp/repos")
        os.makedirs(self.temp_dir, exist_ok=True)

    def run(self):
        logger.info("Polyglot analyzer worker starting...")
        run_consumer(
            self.redis_client,
            POLYGLOT_QUEUE,
            self.process_job,
            self.db_client,
        )

    def process_job(self, job_info):
        job_id = job_info["job_id"]
        repository_url = job_info["repository_url"]
        languages = job_info["languages"]
        repo_path = None
        logger.info(
            "Processing polyglot analysis job %s for repository %s",
            job_id,
            redact_text(repository_url),
        )
        try:
            self.db_client.update_job_status(job_id, "running", 10)
            repo_path = clone_repository(repository_url, job_id, self.temp_dir)
            self.db_client.update_job_status(job_id, "running", 30)
            analysis_results = self.analyzer.analyze_cross_language_dependencies(
                repo_path, languages
            )
            self.db_client.update_job_status(job_id, "running", 80)
            self.store_results(job_id, analysis_results)
            status = complete_component(
                self.redis_client,
                self.db_client,
                job_id=job_id,
                component="polyglot",
                results=analysis_results,
            )
            logger.info("Job %s component polyglot finished with job status %s", job_id, status)
        finally:
            cleanup_repository(repo_path, self.temp_dir)

    def store_results(self, job_id, analysis_results):
        self.db_client.store_polyglot_results(job_id, analysis_results)


if __name__ == "__main__":
    worker = PolyglotAnalysisWorker()
    worker.run()
