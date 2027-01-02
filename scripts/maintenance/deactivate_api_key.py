"""
One-off manual maintenance script, not part of the automated pipeline (run
from the repository root).

Revoke a named API key (see core/auth.py, SECURITY.md). Sets is_active=0
rather than deleting the row, so past attribution
(created_by_key_label/deactivated_by_key_label on registered_agents,
monitoring_logs, monitoring_alerts) stays meaningful.

Usage:
    python scripts/maintenance/deactivate_api_key.py <label>
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.auth import deactivate_key  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Deactivate a named API key (kept, marked inactive; see core/auth.py, SECURITY.md).")
    parser.add_argument("label", help="label of the key, as list_api_keys.py shows it")
    args = parser.parse_args(argv)

    if deactivate_key(args.label):
        print(f"Deactivated API key for label {args.label!r}.")
    else:
        print(f"No API key found for label {args.label!r}.")
        sys.exit(1)


if __name__ == '__main__':
    main()
