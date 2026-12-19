import os
import secrets
from datetime import timedelta


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DATABASE_PATH = os.path.join(INSTANCE_DIR, "exam_system.db")
SECRET_KEY_PATH = os.path.join(INSTANCE_DIR, ".secret_key")


def _load_or_create_secret_key():
    """Load SECRET_KEY from environment or persist a generated key in instance/."""
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key

    os.makedirs(INSTANCE_DIR, exist_ok=True)
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return key

    key = secrets.token_hex(32)
    with open(SECRET_KEY_PATH, "w", encoding="utf-8") as f:
        f.write(key)
    return key


class Config:
    SECRET_KEY = _load_or_create_secret_key()
    DATABASE = DATABASE_PATH
    INSTANCE_DIR = INSTANCE_DIR

    # Session security settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    # Default exam settings
    DEFAULT_PASS_PERCENTAGE = 40.0
    SUBMIT_GRACE_SECONDS = 5
    # Default admin credentials (used only on initial empty DB seed)
    DEFAULT_ADMIN_NAME = "System Administrator"
    DEFAULT_ADMIN_EMAIL = os.environ.get("DEFAULT_ADMIN_EMAIL") or "arpitpa2007@gmail.com"
    DEFAULT_ADMIN_PASSWORD = os.environ.get("DEFAULT_ADMIN_PASSWORD") or "Admin@123"
