from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st

import dashboard_view

st.set_page_config(page_title="AI Security SIEM Dashboard", layout="wide")
st.caption("Gunakan app.py untuk navigasi ke halaman Simulasi, Pelatihan, dan Log.")

dashboard_view.render_dashboard(show_quick_links=False)