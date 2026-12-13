"""
Show the shared database write lock (core.write_lock), or remove it when it
is stale.

    python scripts/maintenance/write_lock.py                 # who holds it, since when
    python scripts/maintenance/write_lock.py --clear-stale   # remove it ONLY if its process is dead

--clear-stale checks again that the process named in the lock no longer
runs on this host; a lock held by a live process, by another host, or that
cannot be read is never removed here.
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.write_lock import clear_stale, lock_path, lock_state  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", help="database whose folder holds the lock (default: the data folder)")
    ap.add_argument("--clear-stale", action="store_true")
    args = ap.parse_args(argv)
    if args.clear_stale:
        st = clear_stale(args.db)
        if st.get("removed"):
            print(f"Removed stale lock {st['path']} (holder {st['info'].get('holder')!r}, pid {st['info'].get('pid')}, "
                  f"since {st['info'].get('since')}): that process no longer runs.")
            return 0
        print(f"Not removed: lock {st['path']} is {st['state']}" + (f" ({st.get('info')})" if st.get("info") else ""))
        return 0 if st["state"] == "free" else 1
    st = lock_state(lock_path(args.db))
    print(f"Lock {st['path']}: {st['state']}" + (f" - {st['info']}" if st.get("info") else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
