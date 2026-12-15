#!/usr/bin/env python3
"""Database readiness and Alembic migration runner for the legacy v1 API."""
from pathlib import Path
import time

from sqlalchemy import text

from database import engine


def wait_for_db():
    """Wait for database to be ready."""
    max_retries = 30
    for i in range(max_retries):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            print("Database is ready!")
            return True
        except Exception:
            print(f"Waiting for database... ({i + 1}/{max_retries})")
            time.sleep(2)

    print("Database connection failed after maximum retries")
    return False


def run_migrations():
    """Apply Alembic migrations to head. No import-time or startup DDL."""
    from alembic import command
    from alembic.config import Config

    config = Config(str(Path(__file__).resolve().with_name("alembic.ini")))
    command.upgrade(config, "head")


def init_database():
    """Wait for the database and apply migrations explicitly."""
    if wait_for_db():
        print("Applying database migrations...")
        run_migrations()
        print("Database migration complete!")
        return True
    return False


if __name__ == "__main__":
    if not init_database():
        raise SystemExit(1)
