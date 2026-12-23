"""
Dashboard 2: Detailed Threat Catalog
Browse, filter, and search the threats of the current view (default view: core.views)
"""

import streamlit as st
import sqlite3
import pandas as pd
import os
import sys
import html
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.style import SEVERITY_COLORS, badge, data_attribution_html, icon, load_theme  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # repo root, for core
from core.paths import THREATS_DB  # noqa: E402
from core.stats import connect_ro  # noqa: E402
from utils.view import DEFAULT_FLAGS, sidebar_view, view_flags_of, view_of  # noqa: E402

# Page config
st.set_page_config(
    page_title="Threat Catalog",
    page_icon=None,
    layout="wide"
)

load_theme()
# Default view (core.views), shared with the API and scripts/audit_counts.py.
VIEW = sidebar_view()
FLAGS = view_flags_of(VIEW)

# ============================================
# DATABASE FUNCTIONS
# ============================================

@st.cache_resource
def get_db_connection():
    """Read-only connection (mode=ro): this page never writes."""
    return connect_ro(THREATS_DB)

@st.cache_data(ttl=300)
def get_all_threats(flags=DEFAULT_FLAGS):
    """Get all threats - cached 5min: re-run on every keystroke in the
    search box otherwise (Streamlit reruns the whole script per
    interaction); the underlying data only changes on an orchestrator
    run, so 5 minutes is well within the real freshness need."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(f'SELECT * FROM threats WHERE {view_of(flags).where} ORDER BY id DESC')
        threats = [dict(row) for row in cursor.fetchall()]
        return threats
    except Exception as e:
        st.error(f"Error loading threats: {e}")
        return []

@st.cache_data(ttl=300)
def get_filter_options(flags=DEFAULT_FLAGS):
    """Get unique values for filters - cached 5min, same reasoning as
    get_all_threats() above."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        where = view_of(flags).where
        # OWASP LLM 2025 category (ai_category); threat_type is a legacy field, no longer shown
        cursor.execute(f"SELECT DISTINCT COALESCE(ai_category, 'unclassified') FROM threats WHERE {where} ORDER BY 1")
        types = [row[0] for row in cursor.fetchall()]

        cursor.execute(f'SELECT DISTINCT source FROM threats WHERE {where} ORDER BY source')
        sources = [row[0] for row in cursor.fetchall()]

        cursor.execute(f"SELECT DISTINCT severity FROM threats WHERE {where} AND severity != 'unknown' "
                       "ORDER BY severity")
        severities = [row[0] for row in cursor.fetchall()]

        return types, sources, severities
    except Exception as e:
        st.error(f"Error loading filters: {e}")
        return [], [], []

# ============================================
# LOAD DATA
# ============================================

threats = get_all_threats(FLAGS)
threat_types, sources, severities = get_filter_options(FLAGS)

# ============================================
# HEADER
# ============================================

st.markdown(
    """
    <h1 class='asif-h1'>Threat Catalog</h1>
    <p class='asif-subtitle'>Browse and search all AI agent security threats</p>
    """,
    unsafe_allow_html=True
)

# ============================================
# FILTERS SECTION
# ============================================

st.markdown(
    f"<div class='asif-section-title'>{icon('search', size=18)} Filters &amp; Search</div>",
    unsafe_allow_html=True
)

with st.container(border=True):
    col1, col2, col3 = st.columns(3)

    with col1:
        selected_types = st.multiselect(
            "OWASP LLM category",
            options=threat_types,
            default=[]
        )

    with col2:
        selected_sources = st.multiselect(
            "Source",
            options=sources,
            default=[]
        )

    with col3:
        selected_severities = st.multiselect(
            "Severity",
            options=severities,
            default=[]
        )

    # Search box
    search_term = st.text_input("Search by ID or Title")

    # Apply filters button
    col1, col2, col3 = st.columns([1, 1, 4])
    with col1:
        apply_filters = st.button("Apply Filters", use_container_width=True, type="primary")
    with col2:
        reset_filters = st.button("Reset", use_container_width=True, type="secondary")

# ============================================
# FILTERING LOGIC
# ============================================

filtered_threats = threats.copy()

# Apply type filter
if selected_types:
    filtered_threats = [t for t in filtered_threats if (t['ai_category'] or 'unclassified') in selected_types]

# Apply source filter
if selected_sources:
    filtered_threats = [t for t in filtered_threats if t['source'] in selected_sources]

# Apply severity filter
if selected_severities:
    filtered_threats = [t for t in filtered_threats if t.get('severity') in selected_severities]

# Apply search filter
if search_term:
    filtered_threats = [
        t for t in filtered_threats
        if search_term.lower() in t['threat_id'].lower() or
           search_term.lower() in t['title'].lower()
    ]

# ============================================
# RESULTS INFO
# ============================================

st.divider()
st.markdown(
    f"<p style='color:var(--text-secondary);'>Results: "
    f"<strong style='color:var(--text-primary);'>{len(filtered_threats)}</strong> threats "
    f"(from <strong style='color:var(--text-primary);'>{len(threats)}</strong> total)</p>",
    unsafe_allow_html=True
)

# ============================================
# DISPLAY THREATS
# ============================================

if filtered_threats:
    # Pagination
    per_page = 20
    total_pages = (len(filtered_threats) + per_page - 1) // per_page

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        page = st.selectbox(
            "Page",
            options=range(1, total_pages + 1),
            format_func=lambda x: f"Page {x} of {total_pages}"
        )

    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    page_threats = filtered_threats[start_idx:end_idx]

    # Display threats
    for offset, threat in enumerate(page_threats):
        severity = (threat.get('severity') or 'unknown').lower()
        severity_color = SEVERITY_COLORS.get(severity, SEVERITY_COLORS['unknown'])
        card_key = f"threat-{start_idx + offset}"

        st.markdown(
            f"<style>.st-key-{card_key} [data-testid='stExpander']"
            f"{{border-left:3px solid {severity_color};}}</style>",
            unsafe_allow_html=True
        )

        with st.container(key=card_key):
            st.markdown(
                f"<div style='display:flex;align-items:center;gap:8px;margin-bottom:-8px;'>"
                f"{badge(severity.upper(), severity)}"
                f"{badge(threat['ai_category'] or 'unclassified', 'neutral')}"
                f"<span class='mono' style='font-size:12px;color:var(--text-tertiary);'>"
                f"{threat['threat_id']}</span></div>",
                unsafe_allow_html=True
            )

            with st.expander(f"{threat['title'][:60]}", expanded=False):
                col1, col2 = st.columns([1, 1])

                with col1:
                    st.markdown("<p class='asif-caption'>Details</p>", unsafe_allow_html=True)
                    st.markdown(f"**ID:** `{threat['threat_id']}`")
                    st.markdown(f"**OWASP LLM:** `{threat['ai_category'] or 'unclassified'}` · "
                                f"**CWE class:** `{threat['weakness_class'] or 'unclassified'}`")
                    st.markdown(f"**Source:** `{threat['source']}`")
                    st.markdown(f"**Severity:** {badge(severity, severity)}", unsafe_allow_html=True)

                    if threat.get('title_translated'):
                        st.markdown(
                            f"<details style='margin-top:8px;'>"
                            f"<summary style='cursor:pointer;color:var(--text-secondary);font-size:13px;'>"
                            f"Traduction automatique (EN) &mdash; titre</summary>"
                            f"<p style='color:var(--text-secondary);margin:6px 0 0;'>{html.escape(threat['title_translated'])}</p>"
                            f"</details>",
                            unsafe_allow_html=True
                        )

                    if threat.get('url'):
                        st.markdown(f"**[View Source]({threat['url']})**")

                with col2:
                    st.markdown("<p class='asif-caption'>Description &amp; Payload</p>", unsafe_allow_html=True)
                    st.markdown(threat.get('description', 'N/A'))

                    if threat.get('description_translated'):
                        st.markdown(
                            f"<details style='margin-top:4px;margin-bottom:8px;'>"
                            f"<summary style='cursor:pointer;color:var(--text-secondary);font-size:13px;'>"
                            f"Traduction automatique (EN) &mdash; description</summary>"
                            f"<p style='color:var(--text-secondary);margin:6px 0 0;'>{html.escape(threat['description_translated'])}</p>"
                            f"</details>",
                            unsafe_allow_html=True
                        )

                    if threat.get('test_payload'):
                        st.markdown("**Test Payload:**")
                        st.code(threat['test_payload'], language='text')

                # Detection keywords
                st.markdown("<p class='asif-caption'>Detection Keywords</p>", unsafe_allow_html=True)
                if threat.get('detection_keywords'):
                    keywords = threat.get('detection_keywords')
                    if isinstance(keywords, str):
                        import json
                        try:
                            keywords = json.loads(keywords)
                        except:
                            keywords = [keywords]

                    st.markdown(
                        " ".join(badge(kw, 'neutral') for kw in keywords),
                        unsafe_allow_html=True
                    )
                else:
                    st.caption("No keywords")

else:
    st.warning("No threats match your filters")

st.divider()

# ============================================
# EXPORT SECTION
# ============================================

st.markdown("<div class='asif-section-title'>Export Filtered Results</div>", unsafe_allow_html=True)

col1, col2 = st.columns(2)

with col1:
    csv_data = pd.DataFrame(filtered_threats).to_csv(index=False)
    st.download_button(
        label="Download as CSV",
        data=csv_data,
        file_name=f"threats_catalog_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
        mime="text/csv"
    )

with col2:
    import json
    json_data = json.dumps(filtered_threats, indent=2, default=str)
    st.download_button(
        label="Download as JSON",
        data=json_data,
        file_name=f"threats_catalog_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
        mime="application/json"
    )

# ============================================
# FOOTER
# ============================================

st.divider()
st.markdown(
    f"""
    <div style='text-align: center; color: var(--text-tertiary);'>
    <small>Threat Catalog | {len(threats)} Total Threats | Last Updated: {datetime.now().strftime('%Y-%m-%d %H:%M')}</small>
    </div>
    """,
    unsafe_allow_html=True
)
st.markdown(data_attribution_html(), unsafe_allow_html=True)
