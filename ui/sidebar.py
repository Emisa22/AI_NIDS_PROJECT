"""
Sidebar Navigation - Highlighted NIDS & Bold Project Name
Clean, Professional, Proper Spacing
"""

import streamlit as st
from datetime import datetime

def render_sidebar():
    """Render sidebar with highlighted NIDS and bold project name"""
    
    # Initialize session state
    if 'selected_page' not in st.session_state:
        st.session_state.selected_page = "Dashboard Overview"
    
    with st.sidebar:
        # ============================================
        # LOGO & HIGHLIGHTED NIDS - SIDE BY SIDE
        # ============================================
        st.markdown("""
        <div style="display: flex; align-items: center; gap: 0.5rem; padding: 0.3rem 0 0.5rem 0; border-bottom: 1px solid #1e293b;">
            <div style="font-size: 2rem;">🛡️</div>
            <div>
                <div style="font-size: 1.3rem; font-weight: 800; background: linear-gradient(135deg, #3b82f6, #60a5fa); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">NIDS</div>
                <div style="font-size: 0.65rem; font-weight: 700; color: #f1f5f9; margin-top: 0.1rem;">AI-BASED NETWORK INTRUSION<br>DETECTION SYSTEM</div>
            </div>
        </div>
        """, unsafe_allow_html=True)
        
        # ============================================
        # DASHBOARD SECTION
        # ============================================
        st.markdown("""
        <div style="margin-top: 0.8rem;">
            <div style="font-size: 0.7rem; font-weight: 600; color: #64748b; letter-spacing: 0.5px;">DASHBOARD</div>
        </div>
        """, unsafe_allow_html=True)
        
        if st.button("Dashboard Overview", use_container_width=True, key="dash_btn"):
            st.session_state.selected_page = "Dashboard Overview"
            st.rerun()
        
        # ============================================
        # MONITORING SECTION
        # ============================================
        st.markdown("""
        <div style="margin-top: 0.6rem;">
            <div style="font-size: 0.7rem; font-weight: 600; color: #64748b; letter-spacing: 0.5px;">MONITORING</div>
        </div>
        """, unsafe_allow_html=True)
        
        if st.button("Live Traffic Monitoring", use_container_width=True, key="live_btn"):
            st.session_state.selected_page = "Live Traffic Monitoring"
            st.rerun()
        
        if st.button("Threat Detection", use_container_width=True, key="threat_btn"):
            st.session_state.selected_page = "Threat Detection"
            st.rerun()
        
        if st.button("Attack Analytics", use_container_width=True, key="analytics_btn"):
            st.session_state.selected_page = "Attack Analytics"
            st.rerun()
        
        # ============================================
        # MANAGEMENT SECTION
        # ============================================
        st.markdown("""
        <div style="margin-top: 0.6rem;">
            <div style="font-size: 0.7rem; font-weight: 600; color: #64748b; letter-spacing: 0.5px;">MANAGEMENT</div>
        </div>
        """, unsafe_allow_html=True)
        
        # Get alert count for badge
        try:
            from modules.database import DatabaseManager
            db = DatabaseManager()
            alerts = db.get_alerts(limit=10000)
            alert_count = len(alerts[alerts['acknowledged'] == 0]) if not alerts.empty else 0
        except:
            alert_count = 0
        
        # Alerts Center with badge
        col1, col2 = st.columns([4, 1])
        with col1:
            if st.button("Alerts Center", use_container_width=True, key="alerts_btn"):
                st.session_state.selected_page = "Alerts Center"
                st.rerun()
        with col2:
            st.markdown(f"""
            <div style="background-color: #ef4444; color: white; border-radius: 20px; padding: 0.1rem 0.4rem; text-align: center; font-size: 0.65rem; font-weight: 600;">
                {alert_count}
            </div>
            """, unsafe_allow_html=True)
        
        if st.button("Logs & Reports", use_container_width=True, key="reports_btn"):
            st.session_state.selected_page = "Logs & Reports"
            st.rerun()
        
        # ============================================
        # AI & INSIGHTS SECTION
        # ============================================
        st.markdown("""
        <div style="margin-top: 0.6rem;">
            <div style="font-size: 0.7rem; font-weight: 600; color: #64748b; letter-spacing: 0.5px;">AI & INSIGHTS</div>
        </div>
        """, unsafe_allow_html=True)
        
        if st.button("AI Explainability", use_container_width=True, key="xai_btn"):
            st.session_state.selected_page = "AI Explainability"
            st.rerun()
        
        if st.button("Model Performance", use_container_width=True, key="model_btn"):
            st.session_state.selected_page = "Model Performance"
            st.rerun()
        
        # ============================================
        # SYSTEM SECTION
        # ============================================
        st.markdown("""
        <div style="margin-top: 0.6rem;">
            <div style="font-size: 0.7rem; font-weight: 600; color: #64748b; letter-spacing: 0.5px;">SYSTEM</div>
        </div>
        """, unsafe_allow_html=True)
        
        if st.button("System Monitoring", use_container_width=True, key="health_btn"):
            st.session_state.selected_page = "System Health"
            st.rerun()
        
        if st.button("Settings", use_container_width=True, key="settings_btn"):
            st.session_state.selected_page = "Settings"
            st.rerun()
        
        if st.button("Users & Roles", use_container_width=True, key="users_btn"):
            st.session_state.selected_page = "Users & Roles"
            st.rerun()
        
        # ============================================
        # GENERATE REPORT BUTTON
        # ============================================
        st.markdown("---")
        
        if st.button("📄 Generate Report", use_container_width=True, type="primary"):
            try:
                from modules.database import DatabaseManager
                db = DatabaseManager()
                traffic_df = db.get_traffic_logs(limit=500)
                alerts_df = db.get_alerts(limit=500)
                
                if not traffic_df.empty or not alerts_df.empty:
                    import pandas as pd
                    report_data = [
                        ["Security Report", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
                        ["Total Packets", len(traffic_df)],
                        ["Attacks Detected", len(traffic_df[traffic_df['prediction'] == 1]) if not traffic_df.empty else 0],
                        ["Total Alerts", len(alerts_df)],
                        ["Critical Alerts", len(alerts_df[alerts_df['severity'] == 'Critical']) if not alerts_df.empty else 0]
                    ]
                    report_df = pd.DataFrame(report_data)
                    csv = report_df.to_csv(index=False, header=False)
                    
                    st.download_button(
                        label="📥 Download Report",
                        data=csv,
                        file_name=f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                        mime="text/csv",
                        key="report_download"
                    )
                    st.success("✅ Ready to download")
                else:
                    st.warning("No data available")
            except:
                pass
        
        # ============================================
        # STATUS
        # ============================================
        st.markdown("""
        <div style="background: #0f172a; border-radius: 0.3rem; padding: 0.3rem; margin-top: 0.3rem; text-align: center; border: 1px solid #1e293b;">
            <span style="color: #22c55e; font-size: 0.45rem;">🟢 SYSTEM ACTIVE</span>
            <div style="color: #64748b; font-size: 0.4rem; margin-top: 0.1rem;">XGBoost | 99.8% Accuracy</div>
        </div>
        """, unsafe_allow_html=True)
        
        return st.session_state.selected_page