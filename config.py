import os
import secrets

# Base directory of the project
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Database file location
DATABASE = os.path.join(BASE_DIR, "database", "database.db")

# Upload folder
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

# Reports folder
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")

# Secret key for Flask sessions — reads from environment or generates a strong fallback
SECRET_KEY = os.environ.get("CYBER_SENTINEL_SECRET_KEY", secrets.token_hex(32))

# Max upload size: 10 MB
MAX_CONTENT_LENGTH = 10 * 1024 * 1024

# Allowed log file extensions
ALLOWED_LOG_EXTENSIONS = {".log", ".txt", ".csv"}
