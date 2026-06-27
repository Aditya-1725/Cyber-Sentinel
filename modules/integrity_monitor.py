import hashlib
import os


MAX_MONITORED_FILES = 2000


def validate_folder_path(folder_path):
    folder_path = (folder_path or "").strip()
    if not folder_path:
        return None, ["Enter a folder path to monitor."]

    absolute_path = os.path.abspath(folder_path)
    if not os.path.isdir(absolute_path):
        return None, ["The folder path does not exist or is not a directory."]

    return absolute_path, []


def scan_folder(folder_path, existing_baselines):
    snapshot = build_snapshot(folder_path)
    events = []
    deleted_paths = []

    for file_path, metadata in snapshot.items():
        previous = existing_baselines.get(file_path)
        if previous is None:
            events.append(
                {
                    "file_path": file_path,
                    "event_type": "New File",
                    "old_hash": None,
                    "new_hash": metadata["file_hash"],
                }
            )
        elif previous["file_hash"] != metadata["file_hash"]:
            events.append(
                {
                    "file_path": file_path,
                    "event_type": "Modified File",
                    "old_hash": previous["file_hash"],
                    "new_hash": metadata["file_hash"],
                }
            )

    for file_path, previous in existing_baselines.items():
        if _is_within_folder(file_path, folder_path) and file_path not in snapshot:
            deleted_paths.append(file_path)
            events.append(
                {
                    "file_path": file_path,
                    "event_type": "Deleted File",
                    "old_hash": previous["file_hash"],
                    "new_hash": None,
                }
            )

    return {
        "folder_path": folder_path,
        "snapshot": snapshot,
        "events": events,
        "deleted_paths": deleted_paths,
        "scanned_files": len(snapshot),
    }


def build_snapshot(folder_path):
    snapshot = {}
    scanned_files = 0

    for root, _, files in os.walk(folder_path):
        for filename in files:
            if scanned_files >= MAX_MONITORED_FILES:
                return snapshot

            file_path = os.path.abspath(os.path.join(root, filename))
            if not os.path.isfile(file_path):
                continue

            try:
                snapshot[file_path] = {
                    "file_hash": calculate_sha256(file_path),
                    "file_size": os.path.getsize(file_path),
                }
                scanned_files += 1
            except OSError:
                continue

    return snapshot


def calculate_sha256(file_path):
    digest = hashlib.sha256()
    with open(file_path, "rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within_folder(file_path, folder_path):
    try:
        return os.path.commonpath([file_path, folder_path]) == folder_path
    except ValueError:
        return False
