import logging
import os
import sys
from pathlib import Path

import redis

SERVICES_DIR = Path(__file__).resolve().parents[2]
if str(SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICES_DIR))

from common.job_coordination import complete_component, queue_name
from common.repo_clone import cleanup_repository, clone_repository, redact_text
from common.worker_runtime import run_consumer
from database_client import DatabaseClient
from javascript_analyzer import JavaScriptAnalyzer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class JavaScriptAnalysisWorker:
    def __init__(self):
        self.redis_client = redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379"))
        self.db_client = DatabaseClient()
        self.analyzer = JavaScriptAnalyzer()
        self.temp_dir = os.getenv("PCARA_REPO_TMP_DIR", "/tmp/repos")
        os.makedirs(self.temp_dir, exist_ok=True)

    def run(self):
        logger.info("JavaScript analyzer worker starting...")
        run_consumer(
            self.redis_client,
            queue_name("javascript"),
            self.process_job,
            self.db_client,
        )

    def process_job(self, job_info):
        job_id = job_info["job_id"]
        repository_url = job_info["repository_url"]
        languages = job_info["languages"]
        analysis_types = job_info.get("analysis_types", [])
        repo_path = None
        logger.info(
            "Processing job %s for repository %s",
            job_id,
            redact_text(repository_url),
        )
        try:
            self.db_client.update_job_status(job_id, "running", 10)
            repo_path = clone_repository(repository_url, job_id, self.temp_dir)
            self.db_client.update_job_status(job_id, "running", 30)
            analysis_results = self.analyzer.analyze_repository(repo_path, analysis_types)
            self.db_client.update_job_status(job_id, "running", 80)
            self.store_results(job_id, analysis_results)
            status = complete_component(
                self.redis_client,
                self.db_client,
                job_id=job_id,
                component="javascript",
                results=analysis_results,
            )
            logger.info("Job %s component javascript finished with job status %s", job_id, status)
        finally:
            cleanup_repository(repo_path, self.temp_dir)

    def store_results(self, job_id, analysis_results):
        self.db_client.store_analysis_results(job_id, analysis_results)


if __name__ == "__main__":
    worker = JavaScriptAnalysisWorker()
    worker.run()
