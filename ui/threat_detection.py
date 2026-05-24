"""
Threat Detection - NO SCROLL VERSION
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go

def render_threat_detection(db, detector):
    """No-scroll threat detection page"""
    
    st.markdown("<h3 style='margin:0; font-size:1rem;'>⚠️ Threat Detection</h3>", unsafe_allow_html=True)
    
    traffic_df = db.get_traffic_logs(limit=200)
    
    if traffic_df.empty:
        st.info("No data")
        return
    
    model_info = detector.get_model_info()
    normal = len(traffic_df[traffic_df['prediction'] == 0])
    attack = len(traffic_df[traffic_df['prediction'] == 1])
    
    col1, col2 = st.columns(2)
    
    with col1:
        fig = go.Figure(data=[go.Pie(labels=['Normal', 'Attack'], values=[normal, attack],
                                     marker_colors=['#22c55e', '#ef4444'], hole=0.4)])
        fig.update_layout(height=200, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        st.metric("Accuracy", f"{model_info['accuracy']*100:.1f}%")
        st.metric("False Alarm", f"{model_info['far']*100:.1f}%")
        st.progress(model_info['accuracy'], text="Confidence")
    
    st.markdown("---")
    threats = traffic_df[traffic_df['prediction'] == 1][['timestamp', 'attack_type', 'confidence']].head(5)
    if not threats.empty:
        st.dataframe(threats, use_container_width=True)
    else:
        st.success("No threats detected")