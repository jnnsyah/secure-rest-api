import logging
import sys
from flask import Flask, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
from config import Config
from database import init_db, seed_users
from routes import api_bp


def create_app():
    # Setup structured logging to stdout (without sensitive data)
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)]
    )
    logger = logging.getLogger("secure_api")

    app = Flask(__name__)
    app.config.from_object(Config)

    # Trust exactly one hop from Nginx reverse proxy
    # Prevents IP spoofing attacks
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Initialize Database and Seed default users
    try:
        init_db(Config.DATABASE_PATH)
        seed_users(
            Config.DATABASE_PATH,
            Config.ADMIN_USERNAME,
            Config.ADMIN_PASSWORD,
            Config.USER_USERNAME,
            Config.USER_PASSWORD
        )
    except Exception as e:
        logger.critical("Failed to initialize database: %s", str(e))
        raise

    # Register blueprints
    app.register_blueprint(api_bp)

    # --------------------------------------------------------------------------
    # Global JSON Error Handlers (No HTML leaks, no stack traces)
    # --------------------------------------------------------------------------
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            "error": "Bad Request",
            "message": getattr(error, "description", "Permintaan tidak valid")
        }), 400

    @app.errorhandler(401)
    def unauthorized(error):
        res = jsonify({
            "error": "Unauthorized",
            "message": getattr(error, "description", "Autentikasi diperlukan")
        })
        res.headers["WWW-Authenticate"] = "Bearer"
        return res, 401

    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            "error": "Forbidden",
            "message": getattr(error, "description", "Akses ditolak")
        }), 403

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            "error": "Not Found",
            "message": "Resource atau endpoint tidak ditemukan"
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({
            "error": "Method Not Allowed",
            "message": "Metode HTTP tidak diizinkan pada endpoint ini"
        }), 405

    @app.errorhandler(409)
    def conflict(error):
        return jsonify({
            "error": "Conflict",
            "message": getattr(error, "description", "Terjadi konflik data")
        }), 409

    @app.errorhandler(413)
    def payload_too_large(error):
        return jsonify({
            "error": "Payload Too Large",
            "message": "Ukuran payload melebihi batas yang diizinkan (maksimal 1 MB)"
        }), 413

    @app.errorhandler(415)
    def unsupported_media_type(error):
        return jsonify({
            "error": "Unsupported Media Type",
            "message": "Content-Type wajib 'application/json'"
        }), 415

    @app.errorhandler(429)
    def ratelimit_handler(error):
        return jsonify({
            "error": "Too Many Requests",
            "message": "Batas permintaan terlampaui"
        }), 429

    @app.errorhandler(500)
    def internal_error(error):
        logger.error("Internal Server Error: %s", str(error))
        # Never leak traceback or internal details to client
        return jsonify({
            "error": "Internal Server Error",
            "message": "Terjadi kesalahan pada server"
        }), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=Config.DEBUG)
