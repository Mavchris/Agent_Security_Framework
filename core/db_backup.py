"""
Complete copy of a SQLite database, for the maintenance scripts' backups
and dry-run copies.

The database runs in WAL mode: committed writes stay in threats.db-wal
until a checkpoint moves them into threats.db. A file copy of threats.db
alone (shutil.copy2, used until 2026-12-13) therefore misses every write
made since the last checkpoint. SQLite's online backup API reads the
database as a connection sees it - WAL included - and writes a single
self-contained file.
"""

import os
import sqlite3


def open_backup(path: str) -> sqlite3.Connection:
    """Open a backup read-only and immutable: SQLite then creates no -wal /
    -shm file next to it (a plain read-only open of a WAL-mode file does).
    A backup is never written after it is made."""
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    uri = "file:" + os.path.abspath(path).replace("\\", "/").replace("?", "%3f").replace("#", "%23")
    return sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True)


def _unique(path: str) -> str:
    base, ext = os.path.splitext(path)
    n = 2
    while os.path.exists(path):
        path, n = f"{base}_{n}{ext}", n + 1
    return path


def backup_db(src_path: str, dst_path: str) -> str:
    """Copy src_path to dst_path through the SQLite backup API (WAL content
    included). Never overwrites an existing file: two backups in the same
    second get _2, _3... before the extension. The source is opened
    read-only. Returns the path actually written."""
    if not os.path.exists(src_path):
        raise FileNotFoundError(src_path)
    dst_path = _unique(dst_path)
    src = sqlite3.connect(f"file:{os.path.abspath(src_path)}?mode=ro", uri=True)
    try:
        dst = sqlite3.connect(dst_path)
        try:
            src.backup(dst)
            # A backup is a plain file: no WAL next to it.
            dst.execute("PRAGMA journal_mode = DELETE")
            ok = dst.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            dst.close()
    finally:
        src.close()
    if ok != "ok":
        raise sqlite3.DatabaseError(f"backup {dst_path} failed its integrity check: {ok}")
    return dst_path
