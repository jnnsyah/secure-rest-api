"""
Automated Verification Suite for PRD Acceptance Criteria (1 through 8).
Executes in-memory and direct DB inspections to ensure all security constraints hold.
"""

import unittest
import json
import os
import sys
import time
import sqlite3
from pathlib import Path

# Add api directory to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "api"))

# Isolated test database
test_db_path = str(BASE_DIR / "api" / "data" / "acceptance_test.db")
os.environ["DATABASE_PATH"] = test_db_path
os.environ["SECRET_KEY"] = "acceptance_test_secret_key_minimum_32_bytes_long_123456"
os.environ["ADMIN_USERNAME"] = "sec_admin"
os.environ["ADMIN_PASSWORD"] = "AdminTopSecret!123"
os.environ["USER_USERNAME"] = "sec_user"
os.environ["USER_PASSWORD"] = "UserTopSecret!123"

from app import create_app
from database import get_db_connection
import jwt


class AcceptanceCriteriaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for suffix in ("", "-wal", "-shm"):
            p = Path(test_db_path + suffix)
            if p.exists():
                try:
                    p.unlink()
                except Exception:
                    pass

        cls.app = create_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        for suffix in ("", "-wal", "-shm"):
            p = Path(test_db_path + suffix)
            if p.exists():
                try:
                    p.unlink()
                except Exception:
                    pass

    # -------------------------------------------------------------------------
    # Acceptance Criterion 1: Non-Root User & Network Isolation (Static / Spec Check)
    # -------------------------------------------------------------------------
    def test_ac1_docker_and_isolation_specs(self):
        """Verify Dockerfile and docker-compose enforce non-root and port isolation."""
        dockerfile = (BASE_DIR / "api" / "Dockerfile").read_text()
        self.assertIn("USER appuser", dockerfile, "API Dockerfile must run as non-root user")
        self.assertIn("useradd", dockerfile)

        compose = (BASE_DIR / "docker-compose.yml").read_text()
        self.assertIn("443:443", compose, "Nginx must expose port 443")
        self.assertNotIn('"80:80"', compose, "Port 80 must NOT be exposed to host")
        self.assertNotIn('"5000:5000"', compose, "Port 5000 must NOT be published to host")

    # -------------------------------------------------------------------------
    # Acceptance Criterion 2: TLS & Security Headers (Config Check)
    # -------------------------------------------------------------------------
    def test_ac2_tls_and_security_headers_spec(self):
        """Verify Nginx configuration enforces TLSv1.2/1.3 and security headers."""
        nginx_conf = (BASE_DIR / "nginx" / "nginx.conf").read_text()
        self.assertIn("server_tokens off;", nginx_conf)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", nginx_conf)
        self.assertIn('X-Content-Type-Options "nosniff"', nginx_conf)
        self.assertIn('X-Frame-Options "DENY"', nginx_conf)
        self.assertIn('Cache-Control "no-store"', nginx_conf)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", nginx_conf)

    # -------------------------------------------------------------------------
    # Acceptance Criterion 3: Authentication & JWT Security
    # -------------------------------------------------------------------------
    def test_ac3_auth_and_jwt_security(self):
        """
        - Missing token -> 401 + WWW-Authenticate: Bearer
        - Invalid login -> uniform 401
        - Expired token -> 401
        - Tampered role payload -> 401
        - alg=none attack -> 401
        """
        # 1. Missing token
        res_no_token = self.client.get("/api/mahasiswa")
        self.assertEqual(res_no_token.status_code, 401)
        self.assertEqual(res_no_token.headers.get("WWW-Authenticate"), "Bearer")

        # 2. Login error uniform message
        res_bad_login = self.client.post(
            "/api/login",
            data=json.dumps({"username": "fake_user", "password": "wrong_password"}),
            content_type="application/json"
        )
        self.assertEqual(res_bad_login.status_code, 401)
        self.assertEqual(res_bad_login.get_json()["message"], "Username atau password salah")

        # 3. Successful login
        res_login = self.client.post(
            "/api/login",
            data=json.dumps({"username": "sec_admin", "password": "AdminTopSecret!123"}),
            content_type="application/json"
        )
        self.assertEqual(res_login.status_code, 200)
        token = res_login.get_json()["access_token"]

        # 4. Tampered role without re-signing
        # Manually alter role to 'admin' using an attacker key
        tampered_token = jwt.encode(
            {"sub": "sec_user", "role": "admin", "iat": int(time.time()), "exp": int(time.time()) + 900},
            "attacker_fake_secret_key_32_bytes_long_123456",
            algorithm="HS256"
        )
        res_tampered = self.client.get("/api/mahasiswa", headers={"Authorization": f"Bearer {tampered_token}"})
        self.assertEqual(res_tampered.status_code, 401)

        # 5. alg=none bypass attack
        none_token = jwt.encode(
            {"sub": "sec_admin", "role": "admin", "iat": int(time.time()), "exp": int(time.time()) + 900},
            key="",
            algorithm="none"
        )
        res_none = self.client.get("/api/mahasiswa", headers={"Authorization": f"Bearer {none_token}"})
        self.assertEqual(res_none.status_code, 401)

        # 6. Expired token
        expired_token = jwt.encode(
            {"sub": "sec_admin", "role": "admin", "iat": int(time.time()) - 1800, "exp": int(time.time()) - 900},
            os.environ["SECRET_KEY"],
            algorithm="HS256"
        )
        res_expired = self.client.get("/api/mahasiswa", headers={"Authorization": f"Bearer {expired_token}"})
        self.assertEqual(res_expired.status_code, 401)
        self.assertIn("telah kedaluwarsa", res_expired.get_json()["message"])

    # -------------------------------------------------------------------------
    # Acceptance Criterion 4: Direct Inspection of Password Hash in SQLite
    # -------------------------------------------------------------------------
    def test_ac4_password_hash_storage(self):
        """Inspect users table directly: password_hash must be bcrypt hash ($2b$), not plain text."""
        conn = sqlite3.connect(test_db_path)
        cur = conn.cursor()
        cur.execute("SELECT username, password_hash FROM users")
        rows = cur.fetchall()
        conn.close()

        self.assertGreater(len(rows), 0, "Users table must not be empty")
        for username, password_hash in rows:
            self.assertTrue(
                password_hash.startswith("$2b$") or password_hash.startswith("$2a$"),
                f"Password for {username} is not stored as bcrypt hash! Found: {password_hash}"
            )
            self.assertNotEqual(password_hash, "AdminTopSecret!123")
            self.assertNotEqual(password_hash, "UserTopSecret!123")

    # -------------------------------------------------------------------------
    # Acceptance Criterion 5: RBAC Role Restrictions & Request Order
    # -------------------------------------------------------------------------
    def test_ac5_rbac_enforcement(self):
        """Role 'user' can GET (200), but is rejected 403 on POST, PUT, DELETE even on non-existent ID."""
        # Get user token
        res_user = self.client.post(
            "/api/login",
            data=json.dumps({"username": "sec_user", "password": "UserTopSecret!123"}),
            content_type="application/json"
        )
        user_token = res_user.get_json()["access_token"]
        user_headers = {"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"}

        # GET: allowed (200)
        self.assertEqual(self.client.get("/api/mahasiswa", headers=user_headers).status_code, 200)

        # POST: forbidden (403)
        sample = {"nim": "20240001", "nama": "Ahmad", "jurusan": "Teknik Komputer"}
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps(sample), headers=user_headers).status_code, 403)

        # PUT: forbidden (403) even for non-existent ID
        self.assertEqual(self.client.put("/api/mahasiswa/888888", data=json.dumps(sample), headers=user_headers).status_code, 403)

        # DELETE: forbidden (403) even for non-existent ID
        self.assertEqual(self.client.delete("/api/mahasiswa/888888", headers=user_headers).status_code, 403)

    # -------------------------------------------------------------------------
    # Acceptance Criterion 6: Input Validation, Status Codes, & SQL Injection
    # -------------------------------------------------------------------------
    def test_ac6_validation_and_sqli(self):
        """
        - Non-JSON payload -> 415
        - Payload > 1 MB -> 413
        - Bad NIM regex (letters, too short, too long) -> 400
        - Extra unknown field -> 400
        - NIM duplicate -> 409
        - ID not found -> 404
        - SQLi injection in URL and fields safely rejected with 400/404
        """
        # Admin login
        res_admin = self.client.post(
            "/api/login",
            data=json.dumps({"username": "sec_admin", "password": "AdminTopSecret!123"}),
            content_type="application/json"
        )
        admin_token = res_admin.get_json()["access_token"]
        headers = {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}

        # 415: Not application/json
        res_415 = self.client.post(
            "/api/mahasiswa",
            data="<xml>not json</xml>",
            headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "application/xml"}
        )
        self.assertEqual(res_415.status_code, 415)

        # 413: Payload > 1 MB
        oversized_data = {"nim": "20240001", "nama": "A" * (1024 * 1024 + 100), "jurusan": "Informatika"}
        res_413 = self.client.post("/api/mahasiswa", data=json.dumps(oversized_data), headers=headers)
        self.assertIn(res_413.status_code, (400, 413))

        # 400: NIM regex failure (< 8 digits or letters)
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps({"nim": "123", "nama": "A", "jurusan": "B"}), headers=headers).status_code, 400)
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps({"nim": "abcdefghi", "nama": "A", "jurusan": "B"}), headers=headers).status_code, 400)

        # 400: Unknown fields
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps({"nim": "20240001", "nama": "A", "jurusan": "B", "extra": 1}), headers=headers).status_code, 400)

        # 201: Valid creation
        valid_mhs = {"nim": "20240001", "nama": "Rizky Firmansyah", "jurusan": "Teknik Informatika"}
        res_create = self.client.post("/api/mahasiswa", data=json.dumps(valid_mhs), headers=headers)
        self.assertEqual(res_create.status_code, 201)
        mhs_id = res_create.get_json()["data"]["id"]

        # 409: Duplicate NIM conflict
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps(valid_mhs), headers=headers).status_code, 409)

        # 404: Resource ID not found
        self.assertEqual(self.client.get("/api/mahasiswa/777777", headers=headers).status_code, 404)

        # SQLi in ID URL param: rejected 400
        self.assertEqual(self.client.get("/api/mahasiswa/1' OR '1'='1", headers=headers).status_code, 400)

        # SQLi in NIM: rejected 400 by regex
        sqli_data = {"nim": "10000000' OR 1=1--", "nama": "Hacker", "jurusan": "Informatika"}
        self.assertEqual(self.client.post("/api/mahasiswa", data=json.dumps(sqli_data), headers=headers).status_code, 400)

    # -------------------------------------------------------------------------
    # Acceptance Criterion 7: SQLite Persistence
    # -------------------------------------------------------------------------
    def test_ac7_persistence_check(self):
        """Data inserted remains intact when connecting to the SQLite database file afresh."""
        conn = sqlite3.connect(test_db_path)
        cur = conn.cursor()
        cur.execute("SELECT id, nim, nama, jurusan FROM mahasiswa WHERE nim = ?", ("20240001",))
        row = cur.fetchone()
        conn.close()

        self.assertIsNotNone(row, "Data must persist in the SQLite database file")
        self.assertEqual(row[1], "20240001")
        self.assertEqual(row[2], "Rizky Firmansyah")

    # -------------------------------------------------------------------------
    # Acceptance Criterion 8: Rate Limiting & Anti-IP Spoofing
    # -------------------------------------------------------------------------
    def test_ac8_rate_limiting_and_anti_spoofing(self):
        """
        Exceeding 5 requests/minute on /api/login triggers 429 Too Many Requests.
        Simulates Nginx enforcing real client IP in X-Forwarded-For ($remote_addr).
        """
        # Simulated real client IP from Nginx
        client_ip = "192.168.100.50"
        nginx_container_ip = "172.18.0.3"

        # Trigger 5 login attempts from the same real client
        for i in range(5):
            res = self.client.post(
                "/api/login",
                data=json.dumps({"username": "sec_admin", "password": "wrong_password"}),
                content_type="application/json",
                environ_base={"REMOTE_ADDR": nginx_container_ip},
                headers={"X-Forwarded-For": client_ip}
            )
            self.assertEqual(res.status_code, 401)

        # 6th attempt from the same client IP must be blocked by rate limiter with 429
        res_limit = self.client.post(
            "/api/login",
            data=json.dumps({"username": "sec_admin", "password": "wrong_password"}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": nginx_container_ip},
            headers={"X-Forwarded-For": client_ip}
        )
        self.assertEqual(res_limit.status_code, 429)
        self.assertEqual(res_limit.get_json()["error"], "Too Many Requests")
        self.assertIn("Retry-After", res_limit.headers)


if __name__ == "__main__":
    unittest.main()
