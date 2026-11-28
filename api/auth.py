import datetime
from functools import wraps
import jwt
from flask import request, jsonify, g
from config import Config
import logging

logger = logging.getLogger("secure_api.auth")


def generate_jwt(username: str, role: str) -> str:
    """
    Generates a signed JWT with HS256 algorithm and 15-minute expiration.
    Payload includes claims: sub, role, iat, exp.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + datetime.timedelta(minutes=Config.JWT_EXPIRATION_MINUTES)
    }
    token = jwt.encode(payload, Config.SECRET_KEY, algorithm=Config.JWT_ALGORITHM)
    return token


def token_required(f):
    """
    Decorator to enforce valid JWT authentication.
    Requires header 'Authorization: Bearer <token>'.
    Enforces HS256 algorithm to prevent alg=none vulnerability.
    Returns 401 Unauthorized with header WWW-Authenticate: Bearer on failure.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header:
            logger.warning("Auth failure: Missing Authorization header from %s", request.remote_addr)
            response = jsonify({
                "error": "Unauthorized",
                "message": "Authorization token required"
            })
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            return response

        parts = auth_header.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            logger.warning("Auth failure: Malformed Authorization header from %s", request.remote_addr)
            response = jsonify({
                "error": "Unauthorized",
                "message": "Format Authorization header harus 'Bearer <token>'"
            })
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            return response

        token = parts[1]
        try:
            # Strictly enforce HS256 algorithm
            payload = jwt.decode(
                token,
                Config.SECRET_KEY,
                algorithms=[Config.JWT_ALGORITHM],
                options={"require": ["sub", "role", "iat", "exp"]}
            )
            g.current_user = {
                "username": payload["sub"],
                "role": payload["role"]
            }
        except jwt.ExpiredSignatureError:
            logger.warning("Auth failure: Expired token from %s", request.remote_addr)
            response = jsonify({
                "error": "Unauthorized",
                "message": "Token telah kedaluwarsa"
            })
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            return response
        except jwt.InvalidTokenError as e:
            logger.warning("Auth failure: Invalid token from %s: %s", request.remote_addr, str(e))
            response = jsonify({
                "error": "Unauthorized",
                "message": "Token tidak valid atau tanda tangan digital salah"
            })
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            return response

        return f(*args, **kwargs)

    return decorated


def role_required(*allowed_roles):
    """
    Decorator to enforce Role-Based Access Control (RBAC).
    Must be used AFTER @token_required.
    Returns 403 Forbidden if user's role is not permitted.
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not user or user.get("role") not in allowed_roles:
                role = user.get("role") if user else "anonymous"
                logger.warning(
                    "RBAC Denied: user '%s' (role: %s) attempted %s %s from %s",
                    user.get("username") if user else "none",
                    role,
                    request.method,
                    request.path,
                    request.remote_addr
                )
                return jsonify({
                    "error": "Forbidden",
                    "message": "Akses ditolak: role tidak memiliki izin untuk operasi ini"
                }), 403
            return f(*args, **kwargs)
        return decorated
    return decorator
