import unittest
import json
import os
import sys
from pathlib import Path

# Add api directory to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "api"))

# Set test environment
test_db_path = str(BASE_DIR / "api" / "data" / "test.db")
os.environ["DATABASE_PATH"] = test_db_path
os.environ["SECRET_KEY"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
os.environ["ADMIN_USERNAME"] = "test_admin"
os.environ["ADMIN_PASSWORD"] = "AdminPass123!"
os.environ["USER_USERNAME"] = "test_user"
os.environ["USER_PASSWORD"] = "UserPass123!"

from app import create_app
from database import get_db_connection
import jwt


class SecureAPITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Remove old test db if exists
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

    def test_01_login_success_and_jwt_format(self):
        """Test successful login returns valid JWT with proper claims."""
        res = self.client.post(
            "/api/login",
            data=json.dumps({"username": "test_admin", "password": "AdminPass123!"}),
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("access_token", data)
        self.assertEqual(data["token_type"], "Bearer")

        # Decode token and verify claims
        decoded = jwt.decode(
            data["access_token"],
            os.environ["SECRET_KEY"],
            algorithms=["HS256"]
        )
        self.assertEqual(decoded["sub"], "test_admin")
        self.assertEqual(decoded["role"], "admin")
        self.assertIn("exp", decoded)
        self.assertIn("iat", decoded)

    def test_02_login_invalid_uniform_error(self):
        """Test login with wrong credentials gives uniform 401 error."""
        res = self.client.post(
            "/api/login",
            data=json.dumps({"username": "non_existent_user", "password": "wrong_password"}),
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 401)
        data = res.get_json()
        self.assertEqual(data["error"], "Unauthorized")
        self.assertEqual(data["message"], "Username atau password salah")

    def test_03_protected_endpoints_without_token(self):
        """Test protected endpoint without token returns 401 with WWW-Authenticate header."""
        res = self.client.get("/api/mahasiswa")
        self.assertEqual(res.status_code, 401)
        self.assertIn("WWW-Authenticate", res.headers)
        self.assertEqual(res.headers["WWW-Authenticate"], "Bearer")

    def test_04_tampered_or_alg_none_token(self):
        """Test token tampering and alg=none are strictly rejected with 401."""
        # Unsigned alg=none token
        none_token = jwt.encode({"sub": "test_admin", "role": "admin"}, key="", algorithm="none")
        res = self.client.get("/api/mahasiswa", headers={"Authorization": f"Bearer {none_token}"})
        self.assertEqual(res.status_code, 401)
        self.assertIn("WWW-Authenticate", res.headers)

        # Tampered signature
        fake_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.fake_signature"
        res2 = self.client.get("/api/mahasiswa", headers={"Authorization": f"Bearer {fake_token}"})
        self.assertEqual(res2.status_code, 401)

    def test_05_rbac_user_vs_admin(self):
        """Test RBAC: user can GET, but forbidden (403) on POST/PUT/DELETE."""
        # Login as user
        res_user = self.client.post(
            "/api/login",
            data=json.dumps({"username": "test_user", "password": "UserPass123!"}),
            content_type="application/json"
        )
        user_token = res_user.get_json()["access_token"]
        user_headers = {
            "Authorization": f"Bearer {user_token}",
            "Content-Type": "application/json"
        }

        # GET is allowed for user
        res_get = self.client.get("/api/mahasiswa", headers=user_headers)
        self.assertEqual(res_get.status_code, 200)

        # POST is forbidden (403) for user
        payload = {"nim": "12345678", "nama": "Budi", "jurusan": "Informatika"}
        res_post = self.client.post("/api/mahasiswa", data=json.dumps(payload), headers=user_headers)
        self.assertEqual(res_post.status_code, 403)

        # PUT is forbidden (403) even for non-existent id
        res_put = self.client.put("/api/mahasiswa/9999", data=json.dumps(payload), headers=user_headers)
        self.assertEqual(res_put.status_code, 403)

        # DELETE is forbidden (403)
        res_del = self.client.delete("/api/mahasiswa/9999", headers=user_headers)
        self.assertEqual(res_del.status_code, 403)

    def test_06_crud_and_validation_pipeline(self):
        """Test full CRUD by admin, validation errors (415, 400, 409, 404)."""
        # Login as admin
        res_admin = self.client.post(
            "/api/login",
            data=json.dumps({"username": "test_admin", "password": "AdminPass123!"}),
            content_type="application/json"
        )
        admin_token = res_admin.get_json()["access_token"]
        admin_headers = {
            "Authorization": f"Bearer {admin_token}",
            "Content-Type": "application/json"
        }

        # 1. Content-Type check -> 415
        res_415 = self.client.post(
            "/api/mahasiswa",
            data="plain text",
            headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "text/plain"}
        )
        self.assertEqual(res_415.status_code, 415)

        # 2. Schema check (Invalid NIM length < 8 digits) -> 400
        bad_nim = {"nim": "1234", "nama": "Andi", "jurusan": "Sistem Informasi"}
        res_400 = self.client.post("/api/mahasiswa", data=json.dumps(bad_nim), headers=admin_headers)
        self.assertEqual(res_400.status_code, 400)

        # 3. Mass-assignment check (Client sending 'id') -> 400
        id_payload = {"id": 10, "nim": "12345678", "nama": "Andi", "jurusan": "Sistem Informasi"}
        res_mass = self.client.post("/api/mahasiswa", data=json.dumps(id_payload), headers=admin_headers)
        self.assertEqual(res_mass.status_code, 400)
        self.assertIn("anti mass-assignment", res_mass.get_json()["message"])

        # 4. Unknown fields check -> 400
        unknown_payload = {"nim": "12345678", "nama": "Andi", "jurusan": "Sistem Informasi", "is_admin": True}
        res_unknown = self.client.post("/api/mahasiswa", data=json.dumps(unknown_payload), headers=admin_headers)
        self.assertEqual(res_unknown.status_code, 400)

        # 5. Successful POST -> 201
        valid_payload = {"nim": "12345678", "nama": "Andi Pratama", "jurusan": "Sistem Informasi"}
        res_create = self.client.post("/api/mahasiswa", data=json.dumps(valid_payload), headers=admin_headers)
        self.assertEqual(res_create.status_code, 201)
        created_data = res_create.get_json()["data"]
        mhs_id = created_data["id"]

        # 6. Duplicate NIM conflict -> 409
        res_conflict = self.client.post("/api/mahasiswa", data=json.dumps(valid_payload), headers=admin_headers)
        self.assertEqual(res_conflict.status_code, 409)

        # 7. GET detail -> 200
        res_detail = self.client.get(f"/api/mahasiswa/{mhs_id}", headers=admin_headers)
        self.assertEqual(res_detail.status_code, 200)
        self.assertEqual(res_detail.get_json()["data"]["nim"], "12345678")

        # 8. GET non-existent detail -> 404
        res_404 = self.client.get("/api/mahasiswa/99999", headers=admin_headers)
        self.assertEqual(res_404.status_code, 404)

        # 9. Invalid URL ID (non-positive integer) -> 400
        res_bad_id = self.client.get("/api/mahasiswa/abc", headers=admin_headers)
        self.assertEqual(res_bad_id.status_code, 400)

        # 10. Update (PUT) -> 200
        update_payload = {"nim": "12345679", "nama": "Andi Pratama S.Kom", "jurusan": "Sistem Informasi"}
        res_update = self.client.put(f"/api/mahasiswa/{mhs_id}", data=json.dumps(update_payload), headers=admin_headers)
        self.assertEqual(res_update.status_code, 200)

        # 11. Delete (DELETE) -> 200
        res_del = self.client.delete(f"/api/mahasiswa/{mhs_id}", headers=admin_headers)
        self.assertEqual(res_del.status_code, 200)

        # Verify deleted
        res_after_del = self.client.get(f"/api/mahasiswa/{mhs_id}", headers=admin_headers)
        self.assertEqual(res_after_del.status_code, 404)

    def test_07_sqli_protection(self):
        """Test SQL injection in URL param or payload fields is safely rejected or handled."""
        # Login as admin
        res_admin = self.client.post(
            "/api/login",
            data=json.dumps({"username": "test_admin", "password": "AdminPass123!"}),
            content_type="application/json"
        )
        token = res_admin.get_json()["access_token"]
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # SQLi in ID URL param: e.g. /api/mahasiswa/1' OR '1'='1
        res_sqli_url = self.client.get("/api/mahasiswa/1' OR '1'='1", headers=headers)
        self.assertEqual(res_sqli_url.status_code, 400)

        # SQLi in NIM (rejected by regex)
        sqli_payload = {"nim": "' OR 1=1--", "nama": "Hacker", "jurusan": "Informatika"}
        res_sqli_nim = self.client.post("/api/mahasiswa", data=json.dumps(sqli_payload), headers=headers)
        self.assertEqual(res_sqli_nim.status_code, 400)


if __name__ == "__main__":
    unittest.main()
