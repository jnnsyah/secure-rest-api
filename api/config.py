import os
from pathlib import Path
from dotenv import load_dotenv

# Base directory of the project
BASE_DIR = Path(__file__).resolve().parent

# Load .env from root or api folder
env_path = BASE_DIR.parent / ".env"
if not env_path.exists():
    env_path = BASE_DIR / ".env"
load_dotenv(dotenv_path=env_path)


class Config:
    DEBUG = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")
    SECRET_KEY = os.getenv("SECRET_KEY")
    if not SECRET_KEY or len(SECRET_KEY.encode("utf-8")) < 32:
        raise ValueError("CRITICAL SECURITY ERROR: SECRET_KEY must be set and at least 32 bytes.")

    # In docker, defaults to /app/data/app.db; locally can be overridden or fallback to ./data/app.db
    db_env = os.getenv("DATABASE_PATH")
    if db_env:
        # If running in linux container with /app/..., keep as is. On Windows, resolve relative paths.
        p = Path(db_env)
        if p.is_absolute():
            DATABASE_PATH = str(p)
        else:
            DATABASE_PATH = str((BASE_DIR.parent / p).resolve())
    else:
        DATABASE_PATH = str((BASE_DIR / "data" / "app.db").resolve())

    # JWT Config
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRATION_MINUTES = 15

    # Seed credentials
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin_stt")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
    USER_USERNAME = os.getenv("USER_USERNAME", "mahasiswa_stt")
    USER_PASSWORD = os.getenv("USER_PASSWORD")

    # Rate Limiting
    RATELIMIT_LOGIN = os.getenv("RATELIMIT_LOGIN", "5 per minute")
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "30 per minute")

    # Max Payload size: 1 MB
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024
