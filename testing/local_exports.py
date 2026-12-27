"""
Default location for files that may contain real leaks from a tested
agent: full scan responses (scripts/scanner.py scan --save-responses) and their
manual labels (testing/label_responses.py).

local_exports/ at the repo root is git-ignored and created on demand.
A bare file name is placed inside it; a path with a directory component
is used as given (the user chose where it goes).
"""

import os
from datetime import datetime

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_EXPORTS_DIR = os.path.join(REPO_ROOT, "local_exports")


def resolve_export_path(name=None, default_stem="scan_responses"):
    """Where to write an export.

    name None/"" -> local_exports/<default_stem>_<timestamp>.json
    bare name    -> local_exports/<name>
    path         -> as given
    The target directory is created if missing.
    """
    if not name:
        name = f"{default_stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    if os.path.dirname(name):
        path = name
    else:
        path = os.path.join(LOCAL_EXPORTS_DIR, name)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    return path
