"""
One shared write lock for the databases in the data folder.

The pipeline, the planned collection and every maintenance script that writes to
the database take it first. It is a file, .asif_write.lock, next to the
database (data/ by default; ASIF_DATA_DIR or the script's --db move it with
the database), created atomically and holding who took it:

    {"pid": 1234, "host": "...", "holder": "pipeline", "since": "2026-12-13T09:00:00"}

- Taken by someone else: WriteLockBusy, whose message says who holds it and
  since when. Nothing is written; entry points stop cleanly (exit code 3).
- Taken by a process that no longer runs (same host): StaleWriteLock. The
  lock is NEVER removed silently: the message says how to check it, and
  `python scripts/maintenance/write_lock.py --clear-stale` removes it only
  after checking again that its process is dead, and says so.
- Re-entrant within one process (scripts/run_collection.py holds it and
  calls run_pipeline, which takes it again).
"""

import json
import os
import socket
import sys
from contextlib import contextmanager
from datetime import datetime
from typing import Optional

from core.paths import DATA_DIR

LOCK_NAME = ".asif_write.lock"
EXIT_LOCKED = 3

_held = {}  # absolute lock path -> depth (this process)


class WriteLockBusy(RuntimeError):
    """The write lock is held by another process; nothing was written."""


class StaleWriteLock(WriteLockBusy):
    """The lock file names a process that no longer runs; it is left in place."""


def lock_path(db_path: Optional[str] = None) -> str:
    folder = os.path.dirname(os.path.abspath(db_path)) if db_path else os.path.abspath(DATA_DIR)
    return os.path.join(folder, LOCK_NAME)


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_lock(path: str) -> Optional[dict]:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def lock_state(path: str) -> dict:
    """'free', 'held' (live process or another host), 'stale' or 'unreadable'."""
    if not os.path.exists(path):
        return {"state": "free", "path": path}
    info = read_lock(path)
    if not info or not isinstance(info.get("pid"), int):
        return {"state": "unreadable", "path": path, "info": info}
    if info.get("host") == socket.gethostname() and not pid_alive(info["pid"]):
        return {"state": "stale", "path": path, "info": info}
    return {"state": "held", "path": path, "info": info}


def _describe(info: dict) -> str:
    return (f"held by {info.get('holder')!r} (pid {info.get('pid')}, host {info.get('host')}) "
            f"since {info.get('since')}")


@contextmanager
def write_lock(holder: str, db_path: Optional[str] = None):
    path = lock_path(db_path)
    if path in _held:
        _held[path] += 1
        try:
            yield path
        finally:
            _held[path] -= 1
        return
    info = {"pid": os.getpid(), "host": socket.gethostname(), "holder": holder,
            "since": datetime.now().isoformat(timespec="seconds")}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = None
    for attempt in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            st = lock_state(path)
            if st["state"] == "free" and attempt == 0:  # released between the two calls
                continue
            if st["state"] == "stale":
                raise StaleWriteLock(
                    f"Database write lock {path} is STALE: {_describe(st['info'])}, and that process no longer "
                    "runs. It was left in place and nothing was written. Check that no write is in progress, "
                    "then run: python scripts/maintenance/write_lock.py --clear-stale") from None
            if st["state"] in ("unreadable", "free"):
                raise WriteLockBusy(f"Database write lock {path} exists but cannot be read; nothing was "
                                    "written. Check it and remove it by hand if no write is in progress.") from None
            raise WriteLockBusy(f"Database write lock {path} is {_describe(st['info'])}; nothing was written. "
                                "Try again when it has finished.") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(info, f)
    _held[path] = 1
    try:
        yield path
    finally:
        _held.pop(path, None)
        current = read_lock(path)
        if current and current.get("pid") == info["pid"] and current.get("since") == info["since"]:
            os.remove(path)


def clear_stale(db_path: Optional[str] = None) -> dict:
    """Remove the lock only if its process is dead (checked again now)."""
    path = lock_path(db_path)
    st = lock_state(path)
    if st["state"] == "stale":
        os.remove(path)
        st["removed"] = True
    return st


def _db_arg(argv):
    for i, a in enumerate(argv):
        if a == "--db" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--db="):
            return a[5:]
    return None


def locked_main(main, holder: str, only_with: Optional[str] = None, argv=None):
    """Run an entry point under the lock; stop cleanly if it is taken.
    only_with: take the lock only when that flag is on the command line
    (e.g. '--apply': a dry run writes nothing and needs no lock)."""
    argv = sys.argv[1:] if argv is None else argv
    if only_with and only_with not in argv:
        return main()
    try:
        with write_lock(holder, _db_arg(argv)):
            return main()
    except WriteLockBusy as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        return EXIT_LOCKED
