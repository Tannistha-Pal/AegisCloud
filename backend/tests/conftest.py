import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from app.main import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_MODEL_DIR", str(tmp_path / "no-models"))
    with TestClient(create_app(f"sqlite:///{tmp_path / 'test.db'}", seed=False)) as value:
        yield value
