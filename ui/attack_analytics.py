"""
Attack Analytics - NO SCROLL VERSION
"""

import streamlit as st
import pandas as pd
import plotly.express as px

def render_attack_analytics(db):
    """No-scroll attack analytics page"""
    
    st.markdown("<h3 style='margin:0; font-size:1rem;'>📈 Attack Analytics</h3>", unsafe_allow_html=True)
    
    traffic_df = db.get_traffic_logs(limit=300)
    
    if traffic_df.empty:
        st.info("No data")
        return
    
    threats = traffic_df[traffic_df['prediction'] == 1]
    
    if threats.empty:
        st.success("No attacks detected")
        return
    
    col1, col2 = st.columns(2)
    
    with col1:
        attack_counts = threats['attack_type'].value_counts()
        fig = px.bar(x=attack_counts.index, y=attack_counts.values, color=attack_counts.values,
                     color_continuous_scale='Reds')
        fig.update_layout(height=220, margin=dict(l=0, r=0, t=10, b=0))
        st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        st.markdown("#### Top Ports")
        top_ports = threats['dst_port'].value_counts().head(5)
        st.dataframe(pd.DataFrame({'Port': top_ports.index, 'Count': top_ports.values}), use_container_width=True)
    
    st.markdown("---")
    st.markdown("#### Top Attackers")
    top_attackers = threats['src_ip'].value_counts().head(5)
    st.dataframe(pd.DataFrame({'IP': top_attackers.index, 'Attacks': top_attackers.values}), use_container_width=True)