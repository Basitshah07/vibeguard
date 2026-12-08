"""Full-build tests: Phase 2 submission safety, Phase 3/4 scanning,
Phase 5 explanations, Phase 6 PDF report + history/compare, FR-02 updates."""
import io
import threading
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import auth_header, register

SECRET_VALUE = "sk-proj-ABCDEFGHIJKLMNOP1234wxyz"


def _email() -> str:
    return f"full-{uuid.uuid4().hex[:10]}@example.com"


def _token(client) -> str:
    return register(client, _email()).json()["access_token"]


def _zip_bytes(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _upload(client, token, files, name="Sample App", **extra):
    return client.post(
        "/api/projects/upload",
        headers=auth_header(token),
        data={"project_name": name, "authorization_confirmed": "true", **extra},
        files={"file": ("project.zip", _zip_bytes(files), "application/zip")},
    )


def _wait_scan(client, token, scan_id):
    for _ in range(60):
        r = client.get(f"/api/scans/{scan_id}", headers=auth_header(token))
        body = r.json()
        if body["scan_status"] in ("completed", "failed"):
            return body
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


VULN_APP = f'''
import hashlib, os, sqlite3

API_KEY = "{SECRET_VALUE}"
DB_PASSWORD = "super-secret-password-123"

def get_user(uid):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)
    return cur.fetchone()

def hash_pw(pw):
    return hashlib.md5(pw.encode()).hexdigest()

os.system("ls " + input())
'''


# --- Phase 2: submission safety ---------------------------------------------

def test_project_create_requires_authorization(client):
    token = _token(client)
    r = client.post("/api/projects", headers=auth_header(token), json={
        "project_name": "No Auth", "project_type": "website",
        "website_url": "https://example.com"})
    assert r.status_code == 400


def test_zip_slip_rejected(client):
    token = _token(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.py", "print('evil')")
    r = client.post("/api/projects/upload", headers=auth_header(token),
                    data={"project_name": "Evil", "authorization_confirmed": "true"},
                    files={"file": ("evil.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 400
    assert "traversal" in r.text or "Unsafe" in r.text


def test_non_zip_rejected(client):
    token = _token(client)
    r = client.post("/api/projects/upload", headers=auth_header(token),
                    data={"project_name": "Nope", "authorization_confirmed": "true"},
                    files={"file": ("code.py", b"print(1)", "text/x-python")})
    assert r.status_code == 400


def test_oversized_uncompressed_rejected(client):
    token = _token(client)
    big = b"0" * (201 * 1024 * 1024)  # > 200MB uncompressed, compresses tiny
    r = _upload(client, token, {"big.txt": big})
    assert r.status_code in (400, 413)


def test_ssrf_private_url_rejected(client):
    from app.config import get_settings
    settings = get_settings()
    old = settings.allow_private_scan_targets
    settings.allow_private_scan_targets = False
    try:
        token = _token(client)
        for bad in ("http://127.0.0.1:8000/admin", "http://169.254.169.254/latest/meta-data/",
                    "http://localhost:8000/"):
            r = client.post("/api/projects", headers=auth_header(token), json={
                "project_name": "SSRF", "project_type": "website", "website_url": bad,
                "authorization_confirmed": True})
            assert r.status_code == 400, (bad, r.text)
        r = client.post("/api/projects", headers=auth_header(token), json={
            "project_name": "SSRF2", "project_type": "repository",
            "repository_url": "file:///etc/passwd", "authorization_confirmed": True})
        assert r.status_code == 400
    finally:
        settings.allow_private_scan_targets = old


def test_combined_scan_type_requires_both_inputs(client):
    token = _token(client)
    created = _upload(client, token, {"a.py": "print('hi')"})
    assert created.status_code == 201, created.text
    pid = created.json()["id"]
    r = client.post("/api/scans", headers=auth_header(token),
                    json={"project_id": pid, "scan_type": "combined"})
    assert r.status_code == 400
    r = client.post("/api/scans", headers=auth_header(token),
                    json={"project_id": pid, "scan_type": "website"})
    assert r.status_code == 400


# --- Phase 3-6: end-to-end source scan ---------------------------------------

def test_end_to_end_source_scan_findings_score_and_pdf(client):
    token = _token(client)
    created = _upload(client, token, {
        "app.py": VULN_APP,
        "requirements.txt": "flask==3.0.0\n",
        "README.md": "# sample\n",
    })
    assert created.status_code == 201, created.text
    pid = created.json()["id"]

    scan = client.post("/api/scans", headers=auth_header(token),
                       json={"project_id": pid, "scan_type": "source_code"})
    assert scan.status_code == 201, scan.text
    scan_id = scan.json()["id"]
    done = _wait_scan(client, token, scan_id)
    assert done["scan_status"] == "completed", done
    assert done["security_score"] is not None and done["security_score"] < 100
    assert done["total_findings"] >= 3

    findings = client.get(f"/api/scans/{scan_id}/findings", headers=auth_header(token))
    assert findings.status_code == 200
    items = findings.json()
    types = {f["vulnerability_type"] for f in items}
    assert "secret_exposed" in types
    assert "sql_injection" in types
    assert "weak_crypto" in types
    # FR-11: explanations are attached and grounded in the finding
    secret_finding = next(f for f in items if f["vulnerability_type"] == "secret_exposed")
    assert secret_finding["simple_explanation"]
    assert secret_finding["remediation"]
    # FR-06: the full secret must NEVER appear anywhere in the API response
    assert SECRET_VALUE not in findings.text
    assert SECRET_VALUE not in str(done)

    # Dashboard reflects the scan (FR-02)
    dash = client.get("/api/dashboard", headers=auth_header(token)).json()
    assert dash["total_projects"] == 1
    assert dash["total_vulnerabilities"] >= 3

    # FR-12: PDF report
    report = client.get(f"/api/scans/{scan_id}/report", headers=auth_header(token))
    assert report.status_code == 200
    assert report.headers["content-type"] == "application/pdf"
    assert report.content.startswith(b"%PDF")
    assert SECRET_VALUE.encode() not in report.content


def test_scan_compare(client):
    token = _token(client)
    created = _upload(client, token, {"app.py": VULN_APP})
    pid = created.json()["id"]
    ids = []
    for _ in range(2):
        s = client.post("/api/scans", headers=auth_header(token),
                        json={"project_id": pid, "scan_type": "source_code"})
        sid = s.json()["id"]
        assert _wait_scan(client, token, sid)["scan_status"] == "completed"
        ids.append(sid)
    r = client.get(f"/api/scans/{ids[1]}/compare/{ids[0]}", headers=auth_header(token))
    assert r.status_code == 200
    body = r.json()
    assert body["new_findings"] == []
    assert body["resolved_findings"] == []
    assert len(body["persistent_findings"]) >= 3


def test_findings_of_other_user_are_404(client):
    token_a, token_b = _token(client), _token(client)
    created = _upload(client, token_a, {"app.py": VULN_APP})
    pid = created.json()["id"]
    s = client.post("/api/scans", headers=auth_header(token_a),
                    json={"project_id": pid, "scan_type": "source_code"})
    sid = s.json()["id"]
    _wait_scan(client, token_a, sid)
    assert client.get(f"/api/scans/{sid}/findings", headers=auth_header(token_b)).status_code == 404
    assert client.get(f"/api/scans/{sid}/report", headers=auth_header(token_b)).status_code == 404


# --- Website scan against a local test server ---------------------------------

class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=abc123")
            self.end_headers()
            self.wfile.write(b"<html><body>hello</body></html>")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):  # quiet
        pass


@pytest.fixture()
def local_site():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def test_website_scan_missing_headers(client, local_site):
    token = _token(client)
    created = client.post("/api/projects", headers=auth_header(token), json={
        "project_name": "Local Site", "project_type": "website",
        "website_url": local_site, "authorization_confirmed": True})
    assert created.status_code == 201, created.text
    pid = created.json()["id"]
    s = client.post("/api/scans", headers=auth_header(token),
                    json={"project_id": pid, "scan_type": "website"})
    assert s.status_code == 201, s.text
    done = _wait_scan(client, token, s.json()["id"])
    assert done["scan_status"] == "completed", done
    findings = client.get(f"/api/scans/{s.json()['id']}/findings",
                          headers=auth_header(token)).json()
    types = {f["vulnerability_type"] for f in findings}
    assert "missing_security_header" in types
    assert "insecure_cookie" in types
    assert "tls_issue" in types  # plain HTTP
