import os
import tempfile

# Must be set before the app (and its cached settings) is imported.
os.environ["TESTING"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-for-local-pytest-only-32+"
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="vibeguard-test-data-")
# Tests run a local HTTP server as a website-scan target (documented test-only flag).
os.environ["ALLOW_PRIVATE_SCAN_TARGETS"] = "1"

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture()
def client():
    # Fresh in-memory store per test module run is shared via the app
    # singleton; tests use unique emails to stay independent.
    return TestClient(app)


def register(client: TestClient, email: str, password: str = "strong-pass-123", name: str = "Test User"):
    return client.post("/api/auth/register", json={"name": name, "email": email, "password": password})


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
