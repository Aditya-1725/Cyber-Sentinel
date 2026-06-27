import os
import re
from collections import Counter
from uuid import uuid4

from werkzeug.utils import secure_filename


ALLOWED_EXTENSIONS = {".log", ".txt"}
MAX_LOG_SIZE_BYTES = 2 * 1024 * 1024

DETECTION_RULES = [
    ("Authentication Failure", "High", re.compile(r"(authentication failure|auth failed|invalid password)", re.I)),
    ("Failed Login", "Medium", re.compile(r"(failed login|failed password|login failed|invalid user)", re.I)),
    ("Suspicious Activity", "High", re.compile(r"(suspicious|malware|exploit|sql injection|xss|privilege escalation)", re.I)),
    ("Error", "Medium", re.compile(r"\b(error|critical|fatal|exception)\b", re.I)),
    ("Warning", "Low", re.compile(r"\b(warn|warning)\b", re.I)),
]


def validate_log_upload(file_storage):
    if not file_storage or not file_storage.filename:
        return ["Select a log file to upload."]

    filename = secure_filename(file_storage.filename)
    extension = os.path.splitext(filename)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        return ["Only .log and .txt files are supported."]

    file_storage.stream.seek(0, os.SEEK_END)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size > MAX_LOG_SIZE_BYTES:
        return ["Log file must be 2 MB or smaller."]

    return []


def save_uploaded_log(file_storage, upload_folder):
    os.makedirs(upload_folder, exist_ok=True)
    original_filename = secure_filename(file_storage.filename)
    extension = os.path.splitext(original_filename)[1].lower()
    stored_filename = f"{uuid4().hex}{extension}"
    stored_path = os.path.join(upload_folder, stored_filename)
    file_storage.save(stored_path)
    return original_filename, stored_filename, stored_path


def analyze_log_file(file_path, original_filename, stored_filename):
    findings = []
    total_lines = 0
    stats = Counter()

    with open(file_path, "r", encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            total_lines += 1
            clean_line = line.strip()
            for category, severity, pattern in DETECTION_RULES:
                if pattern.search(clean_line):
                    findings.append(
                        {
                            "line_number": line_number,
                            "category": category,
                            "severity": severity,
                            "line_text": clean_line[:500],
                        }
                    )
                    stats[category] += 1
                    break

    return {
        "original_filename": original_filename,
        "stored_filename": stored_filename,
        "total_lines": total_lines,
        "findings": findings,
        "findings_count": len(findings),
        "stats": dict(stats),
    }
