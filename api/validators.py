import re
from flask import request, jsonify
import logging

logger = logging.getLogger("secure_api.validators")

# NIM must be 8 to 12 digits
NIM_REGEX = re.compile(r"^[0-9]{8,12}$")
ALLOWED_FIELDS = {"nim", "nama", "jurusan"}


def check_content_type():
    """
    Verifies that Content-Type is strictly application/json.
    Returns error response (415) or None.
    """
    content_type = request.content_type
    if not content_type or "application/json" not in content_type.lower():
        logger.warning("Unsupported Media Type: %s from %s", content_type, request.remote_addr)
        return jsonify({
            "error": "Unsupported Media Type",
            "message": "Content-Type wajib 'application/json'"
        }), 415
    return None


def check_payload_size(max_bytes: int = 1048576):
    """
    Verifies that request content length does not exceed maximum payload size (1 MB).
    Returns error response (413) or None.
    """
    content_length = request.content_length
    if content_length and content_length > max_bytes:
        logger.warning("Payload too large: %d bytes from %s", content_length, request.remote_addr)
        return jsonify({
            "error": "Payload Too Large",
            "message": f"Ukuran payload melebihi batas maksimum ({max_bytes} byte)"
        }), 413
    return None


def validate_id_param(id_val):
    """
    Validates that the URL resource ID is a positive integer.
    Returns (id_int, None) on success or (None, response) on error (400).
    """
    try:
        id_int = int(id_val)
        if id_int <= 0:
            raise ValueError()
        return id_int, None
    except (ValueError, TypeError):
        return None, (jsonify({
            "error": "Bad Request",
            "message": "Parameter ID harus berupa bilangan bulat positif"
        }), 400)


def validate_mahasiswa_payload(data):
    """
    Strict validation of payload for POST/PUT /api/mahasiswa:
    - Must be a JSON object (dict).
    - Checks for unknown fields or 'id' field (anti mass-assignment).
    - Trims whitespace.
    - 'nim': 8-12 digits regex.
    - 'nama': non-empty string <= 100 characters.
    - 'jurusan': non-empty string <= 100 characters.
    Returns (cleaned_data, None) or (None, (response, 400)).
    """
    if not isinstance(data, dict):
        return None, (jsonify({
            "error": "Bad Request",
            "message": "Payload harus berupa objek JSON"
        }), 400)

    # Check for unknown fields or client supplying 'id'
    incoming_keys = set(data.keys())
    if "id" in incoming_keys:
        return None, (jsonify({
            "error": "Bad Request",
            "message": "Field 'id' tidak diizinkan di dalam payload (anti mass-assignment)"
        }), 400)

    unknown_keys = incoming_keys - ALLOWED_FIELDS
    if unknown_keys:
        return None, (jsonify({
            "error": "Bad Request",
            "message": f"Field tidak dikenal ditemukan: {', '.join(sorted(unknown_keys))}"
        }), 400)

    # Check required fields
    for field in ("nim", "nama", "jurusan"):
        if field not in data:
            return None, (jsonify({
                "error": "Bad Request",
                "message": f"Field '{field}' wajib diisi"
            }), 400)

    # Trim and validate
    nim = str(data["nim"]).strip() if isinstance(data["nim"], (str, int)) else ""
    nama = str(data["nama"]).strip() if isinstance(data["nama"], str) else ""
    jurusan = str(data["jurusan"]).strip() if isinstance(data["jurusan"], str) else ""

    if not NIM_REGEX.match(nim):
        return None, (jsonify({
            "error": "Bad Request",
            "message": "NIM wajib berupa digit angka dengan panjang 8-12 karakter"
        }), 400)

    if not nama or len(nama) > 100:
        return None, (jsonify({
            "error": "Bad Request",
            "message": "Nama wajib diisi dan maksimal 100 karakter"
        }), 400)

    if not jurusan or len(jurusan) > 100:
        return None, (jsonify({
            "error": "Bad Request",
            "message": "Jurusan wajib diisi dan maksimal 100 karakter"
        }), 400)

    return {
        "nim": nim,
        "nama": nama,
        "jurusan": jurusan
    }, None
