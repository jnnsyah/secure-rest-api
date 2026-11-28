"""
Live End-to-End Client Test Script for Secure RESTful API.
Can be executed from VM 2 / Client or locally against the running HTTPS Docker container.

Usage:
    python scripts/test_live_server.py --host <IP_PUBLIC_VM_1_OR_DOMAIN> [--cert nginx/certs/server.crt]
Example:
    python scripts/test_live_server.py --host 127.0.0.1 --cert nginx/certs/server.crt
"""

import argparse
import sys
import requests
import json


def print_result(title, success, detail=""):
    symbol = "[PASS]" if success else "[FAIL]"
    print(f"{symbol} {title}")
    if detail:
        print(f"       -> {detail}")


def run_live_tests(host: str, cert_path: str):
    base_url = f"https://{host}"
    print(f"\n{'='*70}")
    print(f"STARTING LIVE E2E SECURITY TESTS AGAINST: {base_url}")
    print(f"CA Certificate Path: {cert_path}")
    print(f"{'='*70}\n")

    # 1. Test TLS verification fails without cert
    try:
        requests.get(f"{base_url}/api/mahasiswa", verify=True, timeout=5)
        print_result("Test 1: Connection without CA cert should be rejected", False, "Expected SSLError, but succeeded!")
    except requests.exceptions.SSLError:
        print_result("Test 1: Connection without CA cert properly rejected by client TLS", True)
    except Exception as e:
        print_result("Test 1: Connection check", False, f"Unexpected error: {e}")

    # 2. Test TLS verification succeeds with cert + security headers check
    try:
        res = requests.get(f"{base_url}/api/mahasiswa", verify=cert_path, timeout=5)
        headers = res.headers
        has_nosniff = headers.get("X-Content-Type-Options") == "nosniff"
        has_deny = headers.get("X-Frame-Options") == "DENY"
        has_nostore = "no-store" in headers.get("Cache-Control", "")
        no_server_version = "nginx/" not in headers.get("Server", "").lower()

        sec_headers_ok = has_nosniff and has_deny and has_nostore and no_server_version
        print_result(
            "Test 2: HTTPS connection with CA cert & Security Headers check",
            sec_headers_ok,
            f"Server header: '{headers.get('Server', '')}', nosniff: {has_nosniff}, DENY: {has_deny}, no-store: {has_nostore}"
        )
    except Exception as e:
        print_result("Test 2: HTTPS connection with CA cert", False, str(e))
        print("Cannot continue if server is unreachable.")
        sys.exit(1)

    # 3. Test 401 Unauthorized without Token + WWW-Authenticate header
    res_no_auth = requests.get(f"{base_url}/api/mahasiswa", verify=cert_path)
    ok_401 = res_no_auth.status_code == 401 and res_no_auth.headers.get("WWW-Authenticate") == "Bearer"
    print_result("Test 3: Access without token returns 401 & WWW-Authenticate", ok_401)

    # 4. Test Login with Admin & User
    # Admin login
    res_admin_login = requests.post(
        f"{base_url}/api/login",
        json={"username": "admin_stt", "password": "AdminSecurePass123!"},
        verify=cert_path
    )
    admin_ok = res_admin_login.status_code == 200 and "access_token" in res_admin_login.json()
    print_result("Test 4a: Admin login returns 200 + JWT", admin_ok)
    admin_token = res_admin_login.json().get("access_token", "") if admin_ok else ""

    # User login
    res_user_login = requests.post(
        f"{base_url}/api/login",
        json={"username": "mahasiswa_stt", "password": "UserSecurePass123!"},
        verify=cert_path
    )
    user_ok = res_user_login.status_code == 200 and "access_token" in res_user_login.json()
    print_result("Test 4b: User login returns 200 + JWT", user_ok)
    user_token = res_user_login.json().get("access_token", "") if user_ok else ""

    # Invalid login uniform message
    res_bad_login = requests.post(
        f"{base_url}/api/login",
        json={"username": "random_fake_user", "password": "wrong_password"},
        verify=cert_path
    )
    bad_login_ok = res_bad_login.status_code == 401 and res_bad_login.json().get("message") == "Username atau password salah"
    print_result("Test 4c: Invalid login returns uniform 401 error", bad_login_ok)

    # 5. Test RBAC (Role user forbidden on POST/PUT/DELETE)
    user_headers = {"Authorization": f"Bearer {user_token}", "Content-Type": "application/json"}
    admin_headers = {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}

    # User GET allowed
    res_u_get = requests.get(f"{base_url}/api/mahasiswa", headers=user_headers, verify=cert_path)
    print_result("Test 5a: Role 'user' can GET data (200 OK)", res_u_get.status_code == 200)

    # User POST forbidden (403)
    sample_mhs = {"nim": "20240999", "nama": "Testing User", "jurusan": "Informatika"}
    res_u_post = requests.post(f"{base_url}/api/mahasiswa", json=sample_mhs, headers=user_headers, verify=cert_path)
    print_result("Test 5b: Role 'user' forbidden to POST (403 Forbidden)", res_u_post.status_code == 403)

    # 6. Admin CRUD & Strict Validation Pipeline
    # 6a. Content-Type check (415)
    res_415 = requests.post(
        f"{base_url}/api/mahasiswa",
        data="not a json",
        headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "text/plain"},
        verify=cert_path
    )
    print_result("Test 6a: Content-Type not JSON rejected (415 Unsupported Media Type)", res_415.status_code == 415)

    # 6b. Schema validation: NIM length invalid (400)
    res_400_nim = requests.post(
        f"{base_url}/api/mahasiswa",
        json={"nim": "123", "nama": "Pendek", "jurusan": "Informatika"},
        headers=admin_headers,
        verify=cert_path
    )
    print_result("Test 6b: NIM < 8 digits rejected (400 Bad Request)", res_400_nim.status_code == 400)

    # 6c. Anti mass-assignment: client sending 'id' (400)
    res_400_id = requests.post(
        f"{base_url}/api/mahasiswa",
        json={"id": 99, "nim": "20240999", "nama": "Injeksi ID", "jurusan": "Informatika"},
        headers=admin_headers,
        verify=cert_path
    )
    print_result("Test 6c: Client sending 'id' field rejected (400 Bad Request)", res_400_id.status_code == 400)

    # 6d. Valid POST (201)
    res_create = requests.post(
        f"{base_url}/api/mahasiswa",
        json=sample_mhs,
        headers=admin_headers,
        verify=cert_path
    )
    created_ok = res_create.status_code == 201
    created_id = res_create.json().get("data", {}).get("id") if created_ok else None
    print_result("Test 6d: Admin creates mahasiswa (201 Created)", created_ok, f"Created ID: {created_id}")

    # 6e. Duplicate NIM (409)
    res_conflict = requests.post(
        f"{base_url}/api/mahasiswa",
        json=sample_mhs,
        headers=admin_headers,
        verify=cert_path
    )
    print_result("Test 6e: Duplicate NIM rejected (409 Conflict)", res_conflict.status_code == 409)

    # 6f. Update PUT (200) & GET detail (200)
    if created_id:
        update_data = {"nim": "20240999", "nama": "Testing User Updated", "jurusan": "Sistem Informasi"}
        res_put = requests.put(f"{base_url}/api/mahasiswa/{created_id}", json=update_data, headers=admin_headers, verify=cert_path)
        print_result("Test 6f: Admin updates mahasiswa (200 OK)", res_put.status_code == 200)

        # 6g. Delete DELETE (200)
        res_del = requests.delete(f"{base_url}/api/mahasiswa/{created_id}", headers=admin_headers, verify=cert_path)
        print_result("Test 6g: Admin deletes mahasiswa (200 OK)", res_del.status_code == 200)

        # 6h. Verify 404 after delete
        res_404 = requests.get(f"{base_url}/api/mahasiswa/{created_id}", headers=admin_headers, verify=cert_path)
        print_result("Test 6h: Deleted record returns 404 Not Found", res_404.status_code == 404)

    # 7. SQL Injection Protection
    res_sqli = requests.get(f"{base_url}/api/mahasiswa/1' OR '1'='1", headers=admin_headers, verify=cert_path)
    print_result("Test 7: SQLi payload in URL rejected (400 Bad Request)", res_sqli.status_code == 400)

    # 8. Rate Limiting Check on Login
    print("\nExecuting Rate Limiting check (attempting rapid logins)...")
    hit_limit = False
    for i in range(7):
        r = requests.post(
            f"{base_url}/api/login",
            json={"username": "admin_stt", "password": "WrongPassword!"},
            verify=cert_path
        )
        if r.status_code == 429:
            hit_limit = True
            break
    print_result("Test 8: Rapid login requests triggered Rate Limit (429 Too Many Requests)", hit_limit)

    print(f"\n{'='*70}")
    print("ALL LIVE TESTS COMPLETED")
    print(f"{'='*70}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Live E2E Security Test for Secure API")
    parser.add_argument("--host", required=True, help="IP address or host of API server (e.g. 54.255.12.34 or 127.0.0.1)")
    parser.add_argument("--cert", default="nginx/certs/server.crt", help="Path to server.crt CA certificate file")
    args = parser.parse_args()

    run_live_tests(args.host, args.cert)
