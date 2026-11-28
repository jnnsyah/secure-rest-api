from flask import Blueprint, request, jsonify
from config import Config
from database import get_db_connection, verify_password
from auth import generate_jwt, token_required, role_required
from limiter import rate_limit
from validators import (
    check_content_type,
    check_payload_size,
    validate_id_param,
    validate_mahasiswa_payload
)
import logging

logger = logging.getLogger("secure_api.routes")
api_bp = Blueprint("api", __name__, url_prefix="/api")


# --------------------------------------------------------------------------
# Authentication Endpoint
# --------------------------------------------------------------------------
@api_bp.route("/login", methods=["POST"])
@rate_limit(max_requests=5, window_seconds=60, scope="login")
def login():
    """
    POST /api/login -> Authenticate user & issue JWT.
    Rate limited: 5 requests / minute.
    Uniform error message on failure to prevent user enumeration.
    """
    # 1. Content-Type check
    ct_err = check_content_type()
    if ct_err:
        return ct_err

    # 2. Payload size check
    size_err = check_payload_size(Config.MAX_CONTENT_LENGTH)
    if size_err:
        return size_err

    # 3. Parse JSON
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({
            "error": "Bad Request",
            "message": "Payload harus berupa format JSON yang valid"
        }), 400

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not username or not password:
        logger.warning("Login failed: missing credentials from %s", request.remote_addr)
        return jsonify({
            "error": "Unauthorized",
            "message": "Username atau password salah"
        }), 401

    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    # Parameterized query to prevent SQLi
    cursor.execute("SELECT id, username, password_hash, role FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()

    # Verify password hash
    if not user or not verify_password(password, user["password_hash"]):
        # Uniform error message & 401 status to prevent user enumeration
        logger.warning("Login failed: Invalid credentials for user '%s' from %s", username, request.remote_addr)
        return jsonify({
            "error": "Unauthorized",
            "message": "Username atau password salah"
        }), 401

    token = generate_jwt(user["username"], user["role"])
    logger.info("Login success: user '%s' (role: %s) from %s", user["username"], user["role"], request.remote_addr)
    return jsonify({
        "message": "Login berhasil",
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": Config.JWT_EXPIRATION_MINUTES * 60
    }), 200


# --------------------------------------------------------------------------
# Mahasiswa Endpoints (CRUD)
# --------------------------------------------------------------------------

@api_bp.route("/mahasiswa", methods=["GET"])
@rate_limit(max_requests=30, window_seconds=60, scope="general")
@token_required
@role_required("user", "admin")
def get_all_mahasiswa():
    """
    GET /api/mahasiswa -> Get all mahasiswa records.
    Accessible by role 'user' and 'admin'.
    """
    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id, nim, nama, jurusan FROM mahasiswa ORDER BY id ASC")
    rows = cursor.fetchall()
    conn.close()

    mahasiswa_list = [
        {
            "id": row["id"],
            "nim": row["nim"],
            "nama": row["nama"],
            "jurusan": row["jurusan"]
        }
        for row in rows
    ]
    return jsonify({
        "status": "success",
        "count": len(mahasiswa_list),
        "data": mahasiswa_list
    }), 200


@api_bp.route("/mahasiswa/<id>", methods=["GET"])
@rate_limit(max_requests=30, window_seconds=60, scope="general")
@token_required
@role_required("user", "admin")
def get_mahasiswa_by_id(id):
    """
    GET /api/mahasiswa/<id> -> Get single mahasiswa detail.
    Accessible by role 'user' and 'admin'.
    """
    id_int, err = validate_id_param(id)
    if err:
        return err

    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    # Parameterized query to prevent SQLi
    cursor.execute("SELECT id, nim, nama, jurusan FROM mahasiswa WHERE id = ?", (id_int,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return jsonify({
            "error": "Not Found",
            "message": f"Data mahasiswa dengan ID {id_int} tidak ditemukan"
        }), 404

    return jsonify({
        "status": "success",
        "data": {
            "id": row["id"],
            "nim": row["nim"],
            "nama": row["nama"],
            "jurusan": row["jurusan"]
        }
    }), 200


@api_bp.route("/mahasiswa", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60, scope="general")
@token_required
@role_required("admin")
def create_mahasiswa():
    """
    POST /api/mahasiswa -> Create new mahasiswa record.
    Accessible ONLY by role 'admin'.
    Strict evaluation pipeline:
    1. Auth (401)
    2. RBAC (403)
    3. Content-Type (415)
    4. Size (413)
    5. Schema (400)
    6. Uniqueness conflict (409)
    """
    # 3. Content-Type check
    ct_err = check_content_type()
    if ct_err:
        return ct_err

    # 4. Payload size check
    size_err = check_payload_size(Config.MAX_CONTENT_LENGTH)
    if size_err:
        return size_err

    # 5. Schema validation
    payload = request.get_json(silent=True)
    clean_data, val_err = validate_mahasiswa_payload(payload)
    if val_err:
        return val_err

    # 6. Check unique NIM conflict (409)
    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM mahasiswa WHERE nim = ?", (clean_data["nim"],))
    existing = cursor.fetchone()
    if existing:
        conn.close()
        return jsonify({
            "error": "Conflict",
            "message": f"NIM '{clean_data['nim']}' sudah terdaftar"
        }), 409

    # Insert into database using parameterized query
    cursor.execute(
        "INSERT INTO mahasiswa (nim, nama, jurusan) VALUES (?, ?, ?)",
        (clean_data["nim"], clean_data["nama"], clean_data["jurusan"])
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()

    logger.info("Mahasiswa created: ID %d, NIM %s", new_id, clean_data["nim"])
    return jsonify({
        "status": "success",
        "message": "Data mahasiswa berhasil ditambahkan",
        "data": {
            "id": new_id,
            "nim": clean_data["nim"],
            "nama": clean_data["nama"],
            "jurusan": clean_data["jurusan"]
        }
    }), 201


@api_bp.route("/mahasiswa/<id>", methods=["PUT"])
@rate_limit(max_requests=30, window_seconds=60, scope="general")
@token_required
@role_required("admin")
def update_mahasiswa(id):
    """
    PUT /api/mahasiswa/<id> -> Update existing mahasiswa record.
    Accessible ONLY by role 'admin'.
    Strict evaluation pipeline:
    1. Auth (401)
    2. RBAC (403)
    3. Content-Type (415)
    4. Size (413)
    5. Schema & URL param (400)
    6. Existence (404)
    7. Uniqueness conflict (409)
    """
    # 3. Content-Type check
    ct_err = check_content_type()
    if ct_err:
        return ct_err

    # 4. Payload size check
    size_err = check_payload_size(Config.MAX_CONTENT_LENGTH)
    if size_err:
        return size_err

    # 5. Schema & URL param validation
    id_int, err = validate_id_param(id)
    if err:
        return err

    payload = request.get_json(silent=True)
    clean_data, val_err = validate_mahasiswa_payload(payload)
    if val_err:
        return val_err

    # 6. Check existence in DB (404)
    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM mahasiswa WHERE id = ?", (id_int,))
    item = cursor.fetchone()
    if not item:
        conn.close()
        return jsonify({
            "error": "Not Found",
            "message": f"Data mahasiswa dengan ID {id_int} tidak ditemukan"
        }), 404

    # 7. Check NIM duplicate conflict with other records (409)
    cursor.execute("SELECT id FROM mahasiswa WHERE nim = ? AND id != ?", (clean_data["nim"], id_int))
    duplicate = cursor.fetchone()
    if duplicate:
        conn.close()
        return jsonify({
            "error": "Conflict",
            "message": f"NIM '{clean_data['nim']}' sudah digunakan oleh data lain"
        }), 409

    cursor.execute(
        "UPDATE mahasiswa SET nim = ?, nama = ?, jurusan = ? WHERE id = ?",
        (clean_data["nim"], clean_data["nama"], clean_data["jurusan"], id_int)
    )
    conn.commit()
    conn.close()

    logger.info("Mahasiswa updated: ID %d", id_int)
    return jsonify({
        "status": "success",
        "message": "Data mahasiswa berhasil diperbarui",
        "data": {
            "id": id_int,
            "nim": clean_data["nim"],
            "nama": clean_data["nama"],
            "jurusan": clean_data["jurusan"]
        }
    }), 200


@api_bp.route("/mahasiswa/<id>", methods=["DELETE"])
@rate_limit(max_requests=30, window_seconds=60, scope="general")
@token_required
@role_required("admin")
def delete_mahasiswa(id):
    """
    DELETE /api/mahasiswa/<id> -> Delete mahasiswa record.
    Accessible ONLY by role 'admin'.
    Strict evaluation pipeline:
    1. Auth (401)
    2. RBAC (403)
    3. URL Param (400)
    4. Existence (404)
    """
    id_int, err = validate_id_param(id)
    if err:
        return err

    conn = get_db_connection(Config.DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM mahasiswa WHERE id = ?", (id_int,))
    item = cursor.fetchone()
    if not item:
        conn.close()
        return jsonify({
            "error": "Not Found",
            "message": f"Data mahasiswa dengan ID {id_int} tidak ditemukan"
        }), 404

    cursor.execute("DELETE FROM mahasiswa WHERE id = ?", (id_int,))
    conn.commit()
    conn.close()

    logger.info("Mahasiswa deleted: ID %d", id_int)
    return jsonify({
        "status": "success",
        "message": "Data mahasiswa berhasil dihapus"
    }), 200
