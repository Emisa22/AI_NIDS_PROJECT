"""
Alerts Center - NO SCROLL VERSION
"""

import streamlit as st
import pandas as pd

def render_alerts_center(db, alert_manager):
    """No-scroll alerts center"""
    
    st.markdown("<h3 style='margin:0; font-size:1rem;'>🔔 Alerts</h3>", unsafe_allow_html=True)
    
    alerts_df = db.get_alerts()
    
    if alerts_df.empty:
        st.info("No alerts")
        return
    
    stats = alert_manager.get_statistics()
    
    col1, col2, col3, col4 = st.columns(4)
    with col1: st.metric("Total", stats['total'])
    with col2: st.metric("Critical", stats['critical'])
    with col3: st.metric("High", stats['high'])
    with col4: st.metric("Acknowledged", stats['acknowledged'])
    
    st.markdown("---")
    display = alerts_df[['timestamp', 'threat_type', 'severity', 'confidence']].head(8)
    st.dataframe(display, use_container_width=True)
    
    csv = alerts_df.to_csv(index=False)
    st.download_button("📥 Export", csv, "alerts.csv")