"""Pytest configuration and shared fixtures."""
from __future__ import annotations
import os
import pytest

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./data/test_ptw.db")
os.environ.setdefault("UPLOAD_DIR", "./uploads")
os.environ.setdefault("APP_SECRET_KEY", "test-secret-not-for-production")

from pathlib import Path

@pytest.fixture(autouse=True)
def ensure_dirs():
    Path("./data").mkdir(exist_ok=True)
    Path("./uploads").mkdir(exist_ok=True)
    yield
