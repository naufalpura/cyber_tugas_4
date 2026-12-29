from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st

import dashboard_view

st.set_page_config(page_title="AI Security SIEM", layout="wide")

with st.sidebar:
    st.title("AI Security SIEM")
    st.caption(
        "Simulasi end-to-end deteksi intrusi: traffic, AI inference, SOAR, dashboard."
    )
    st.page_link("pages/1_Simulasi.py", label="Simulasi")
    st.page_link("pages/2_Pelatihan.py", label="Pelatihan")
    st.page_link("pages/3_Log_Sumber.py", label="Log & Monitoring")
    st.divider()
    dashboard_view.render_sidebar_status()

dashboard_view.render_dashboard(show_quick_links=False)