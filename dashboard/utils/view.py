"""
Default view for the Streamlit pages (Vague D1 part 5): the same
core.views.default_view() as the API and scripts/audit_counts.py, with the
inclusions as sidebar toggles (shared by every page through
st.session_state) and a banner whenever one of them is on.
"""

import os
import sys

import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from core import paths  # noqa: E402
from core.stats import connect_ro  # noqa: E402
from core.views import EXCLUSION_LABELS, INCLUSIONS, View, default_view  # noqa: E402

_TOGGLE_LABELS = {
    "include_synthetic": "Include synthetic rows",
    "include_duplicates": "Include linked duplicates",
    "include_non_relevant": "Include rows not relevant to AI",
    "include_disabled_sources": "Include disabled sources",
    "include_withdrawn": "Include rejected or withdrawn advisories",
}


DEFAULT_FLAGS = (False,) * len(INCLUSIONS)


def view_flags_of(view: View) -> tuple:
    return tuple(getattr(view, k) for k in INCLUSIONS)


def view_flags() -> tuple:
    """The inclusions, from the sidebar (all off = default view).
    A tuple, so cached functions can take it as an argument."""
    st.sidebar.markdown("**View**")
    return tuple(st.sidebar.toggle(_TOGGLE_LABELS[k], key=f"asif_{k}", value=False) for k in INCLUSIONS)


def view_of(flags: tuple) -> View:
    return default_view(**dict(zip(INCLUSIONS, flags)))


def view_banner(view: View):
    """Says what is counted. Warning banner when the view is not the default one."""
    if view.is_default:
        st.caption("Default view: real, AI-relevant, unique rows from active sources "
                   "(excluded: " + ", ".join(EXCLUSION_LABELS[k] for k in INCLUSIONS) + ").")
    else:
        st.warning("Not the default view - these figures also include: "
                   + ", ".join(EXCLUSION_LABELS[k] for k in view.inclusions) + ".")


def sidebar_view() -> View:
    """Toggles + banner; returns the View to query with."""
    view = view_of(view_flags())
    view_banner(view)
    return view


@st.cache_resource
def ro_connection():
    """Read-only connection (mode=ro): the threat pages cannot write."""
    return connect_ro(paths.THREATS_DB)
