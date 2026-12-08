"""Phase 1 acceptance tests: FR-01 auth, FR-02 dashboard, ownership checks."""
import uuid

from conftest import auth_header, register


def _email() -> str:
    return f"user-{uuid.uuid4().hex[:10]}@example.com"


def test_register_success_and_no_password_hash_leaked(client):
    r = register(client, _email())
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["access_token"]
    assert body["user"]["email"]
    assert "password_hash" not in body["user"]
    assert "password" not in str(body).lower().replace("password_hash", "")


def test_register_duplicate_email_rejected(client):
    email = _email()
    assert register(client, email).status_code == 201
    r = register(client, email)
    assert r.status_code == 400


def test_register_short_password_rejected(client):
    r = register(client, _email(), password="short")
    assert r.status_code == 422


def test_login_success(client):
    email = _email()
    register(client, email)
    r = client.post("/api/auth/login", json={"email": email, "password": "strong-pass-123"})
    assert r.status_code == 200
    assert r.json()["access_token"]


def test_login_wrong_password_rejected(client):
    email = _email()
    register(client, email)
    r = client.post("/api/auth/login", json={"email": email, "password": "wrong-password"})
    assert r.status_code == 401


def test_dashboard_requires_auth(client):
    assert client.get("/api/dashboard").status_code == 401


def test_dashboard_zeroed_for_new_user(client):
    token = register(client, _email()).json()["access_token"]
    r = client.get("/api/dashboard", headers=auth_header(token))
    assert r.status_code == 200
    body = r.json()
    assert body["total_projects"] == 0
    assert body["total_vulnerabilities"] == 0
    assert body["critical_vulnerabilities"] == 0
    assert body["high_vulnerabilities"] == 0
    assert body["medium_vulnerabilities"] == 0
    assert body["low_vulnerabilities"] == 0
    assert body["recent_scans"] == []
    assert body["latest_project_scores"] == []


def test_user_b_cannot_see_user_a_project(client):
    token_a = register(client, _email()).json()["access_token"]
    token_b = register(client, _email()).json()["access_token"]

    created = client.post(
        "/api/projects",
        headers=auth_header(token_a),
        json={"project_name": "A's App", "project_type": "website",
              "website_url": "https://example.com", "authorization_confirmed": True},
    )
    assert created.status_code == 201, created.text
    project_id = created.json()["id"]

    # B's list must not contain A's project
    b_list = client.get("/api/projects", headers=auth_header(token_b))
    assert b_list.status_code == 200
    assert all(p["id"] != project_id for p in b_list.json())

    # B fetching A's project directly must 404
    b_get = client.get(f"/api/projects/{project_id}", headers=auth_header(token_b))
    assert b_get.status_code == 404

    # A's dashboard counts only A's project
    dash_a = client.get("/api/dashboard", headers=auth_header(token_a)).json()
    dash_b = client.get("/api/dashboard", headers=auth_header(token_b)).json()
    assert dash_a["total_projects"] == 1
    assert dash_b["total_projects"] == 0


def test_password_reset_flow(client):
    email = _email()
    register(client, email, password="old-password-1")
    req = client.post("/api/auth/password-reset/request", json={"email": email})
    assert req.status_code == 200
    token = req.json()["reset_token_dev_only"]  # present only in testing mode
    confirm = client.post("/api/auth/password-reset/confirm",
                          json={"token": token, "new_password": "new-password-2"})
    assert confirm.status_code == 200
    # Old password fails, new one works
    assert client.post("/api/auth/login", json={"email": email, "password": "old-password-1"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": email, "password": "new-password-2"}).status_code == 200
