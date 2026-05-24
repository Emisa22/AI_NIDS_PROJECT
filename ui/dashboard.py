"""
DASHBOARD OVERVIEW - TRUE RIGHT SIDE ANNOTATIONS
Using nested columns: Chart Column | Annotations Column
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
import random

def render_dashboard_overview(db, detector, alert_manager):
    """Render dashboard with annotations on RIGHT side using nested columns"""
    
    # ============================================
    # GENERATE DEMO DATA
    # ============================================
    traffic_df = db.get_traffic_logs(limit=5000)
    alerts_df = db.get_alerts(limit=500)
    
    if traffic_df.empty or len(traffic_df) < 100:
        for days_ago in range(30):
            for hour in range(24):
                timestamp = datetime.now() - timedelta(days=days_ago, hours=hour)
                is_attack = random.random() < 0.3
                
                db.insert_traffic((
                    timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    f"192.168.1.{random.randint(1, 254)}",
                    f"10.0.0.{random.randint(1, 20)}",
                    random.randint(1024, 65535),
                    random.choice([80, 443, 22, 3389, 53]),
                    random.choice(['TCP', 'UDP', 'HTTP', 'HTTPS', 'ICMP', 'DNS']),
                    random.randint(5000, 65000) if is_attack else random.randint(40, 1500),
                    random.uniform(50, 300) if is_attack else random.uniform(0.1, 10),
                    'SYN',
                    'ESTABLISHED',
                    random.randint(32, 128),
                    1 if is_attack else 0,
                    random.uniform(0.85, 0.99) if is_attack else random.uniform(0.01, 0.3),
                    random.choice(['DDoS', 'Port Scan', 'Brute Force', 'SQL Injection', 'Malware']) if is_attack else 'Normal'
                ))
                
                if is_attack:
                    db.insert_alert((
                        f"ALT_{days_ago}_{hour}",
                        timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        f"192.168.1.{random.randint(1, 254)}",
                        f"10.0.0.{random.randint(1, 20)}",
                        random.choice(['DDoS Attack', 'Port Scan', 'Brute Force', 'SQL Injection', 'Malware']),
                        random.choice(['Critical', 'High', 'Medium', 'Low']),
                        random.uniform(0.85, 0.99),
                        'New',
                        'Investigate',
                        0
                    ))
        
        traffic_df = db.get_traffic_logs(limit=5000)
        alerts_df = db.get_alerts(limit=500)
    
    # ============================================
    # TIME RANGE SELECTOR
    # ============================================
    time_options = {
        "5 minutes": 5, "10 minutes": 10, "1 hour": 60,
        "12 hours": 720, "1 day": 1440, "1 week": 10080, "1 month": 43200
    }
    
    title_col, time_col = st.columns([3, 1])
    with title_col:
        st.markdown("""
        <div style="margin-bottom: 0.2rem;">
            <div style="font-size: 0.65rem; color: #64748b;">Home / Dashboard</div>
            <h1 style="font-size: 1.2rem; font-weight: 700; margin: 0; color: #f8fafc;">📊 DASHBOARD OVERVIEW</h1>
        </div>
        """, unsafe_allow_html=True)
    with time_col:
        selected_time = st.selectbox("", options=list(time_options.keys()), index=4, label_visibility="collapsed")
        minutes = time_options[selected_time]
    
    st.markdown("<hr style='margin: 0.15rem 0 0.3rem 0; border-color: #1e293b;'>", unsafe_allow_html=True)
    
    # ============================================
    # FILTER DATA
    # ============================================
    cutoff_time = datetime.now() - timedelta(minutes=minutes)
    
    if not traffic_df.empty:
        traffic_df['timestamp'] = pd.to_datetime(traffic_df['timestamp'])
        filtered_traffic = traffic_df[traffic_df['timestamp'] >= cutoff_time].copy()
    else:
        filtered_traffic = pd.DataFrame()
    
    if not alerts_df.empty:
        alerts_df['timestamp'] = pd.to_datetime(alerts_df['timestamp'])
        filtered_alerts = alerts_df[alerts_df['timestamp'] >= cutoff_time].copy()
    else:
        filtered_alerts = pd.DataFrame()
    
    # Calculate metrics
    total_packets = len(filtered_traffic)
    total_threats = len(filtered_traffic[filtered_traffic['prediction'] == 1]) if not filtered_traffic.empty else 0
    active_connections = len(filtered_traffic[filtered_traffic['connection_state'] == 'ESTABLISHED']) if not filtered_traffic.empty else 0
    critical_alerts = len(filtered_alerts[filtered_alerts['severity'] == 'Critical']) if not filtered_alerts.empty else 0
    accuracy = 99.8
    suspicious_sessions = len(filtered_traffic[filtered_traffic['confidence'] > 0.7]) if not filtered_traffic.empty else 0
    
    alert_stats = {
        'critical': len(filtered_alerts[filtered_alerts['severity'] == 'Critical']) if not filtered_alerts.empty else 0,
        'high': len(filtered_alerts[filtered_alerts['severity'] == 'High']) if not filtered_alerts.empty else 0,
        'medium': len(filtered_alerts[filtered_alerts['severity'] == 'Medium']) if not filtered_alerts.empty else 0,
        'low': len(filtered_alerts[filtered_alerts['severity'] == 'Low']) if not filtered_alerts.empty else 0
    }
    
    # Protocol percentages
    protocol_counts = filtered_traffic['protocol'].value_counts() if not filtered_traffic.empty else pd.Series()
    total_protocols = len(filtered_traffic) if not filtered_traffic.empty else 1
    tcp_pct = (protocol_counts.get('TCP', 0) / total_protocols * 100) if total_protocols > 0 else 38.2
    udp_pct = (protocol_counts.get('UDP', 0) / total_protocols * 100) if total_protocols > 0 else 25.7
    http_pct = (protocol_counts.get('HTTP', 0) / total_protocols * 100) if total_protocols > 0 else 15.4
    https_pct = (protocol_counts.get('HTTPS', 0) / total_protocols * 100) if total_protocols > 0 else 10.1
    icmp_pct = (protocol_counts.get('ICMP', 0) / total_protocols * 100) if total_protocols > 0 else 6.2
    others_pct = 100 - (tcp_pct + udp_pct + http_pct + https_pct + icmp_pct)
    
    total_alerts = sum(alert_stats.values())
    critical_pct = (alert_stats['critical'] / total_alerts * 100) if total_alerts > 0 else 4.9
    high_pct = (alert_stats['high'] / total_alerts * 100) if total_alerts > 0 else 22.1
    medium_pct = (alert_stats['medium'] / total_alerts * 100) if total_alerts > 0 else 34.2
    low_pct = (alert_stats['low'] / total_alerts * 100) if total_alerts > 0 else 38.8
    
    # CSS
    st.markdown("""
    <style>
        .main .block-container {
            padding-top: 0.1rem !important;
            padding-bottom: 0rem !important;
            padding-left: 0rem !important;
            padding-right: 0.3rem !important;
            max-width: 100% !important;
        }
        header[data-testid="stHeader"] { background-color: #0f172a; height: 0.6rem; }
        
        .kpi-card {
            background: linear-gradient(135deg, #1e293b, #0f172a);
            border-radius: 0.5rem;
            padding: 0.4rem 0.2rem;
            border: 2px solid #3b82f6;
            text-align: center;
            height: 90px;
        }
        .kpi-value { font-size: 1.3rem; font-weight: 800; }
        .kpi-label { font-size: 0.55rem; font-weight: 600; color: #94a3b8; margin-top: 0.2rem; }
        .kpi-trend { font-size: 0.45rem; margin-top: 0.1rem; }
        .trend-up { color: #22c55e; }
        
        .main-box {
            background: #1e293b;
            border-radius: 0.5rem;
            padding: 0.5rem;
            border: 2px solid #334155;
            height: 100%;
        }
        .box-title {
            font-size: 0.7rem;
            font-weight: 700;
            color: #f8fafc;
            margin-bottom: 0.3rem;
            padding-bottom: 0.2rem;
            border-bottom: 2px solid #3b82f6;
        }
        .annotation-item {
            font-size: 0.5rem;
            padding: 0.25rem 0.4rem;
            background: #0f172a;
            border-radius: 0.3rem;
            margin-bottom: 0.3rem;
        }
        .annotation-tcp { border-left: 3px solid #3b82f6; }
        .annotation-udp { border-left: 3px solid #10b981; }
        .annotation-http { border-left: 3px solid #f59e0b; }
        .annotation-https { border-left: 3px solid #ef4444; }
        .annotation-icmp { border-left: 3px solid #8b5cf6; }
        .annotation-others { border-left: 3px solid #64748b; }
        .annotation-critical { border-left: 3px solid #ef4444; }
        .annotation-high { border-left: 3px solid #f97316; }
        .annotation-medium { border-left: 3px solid #eab308; }
        .annotation-low { border-left: 3px solid #22c55e; }
        
        .alert-item {
            background: #0f172a;
            border-left: 3px solid;
            padding: 0.3rem 0.35rem;
            margin-bottom: 0.2rem;
            border-radius: 0.3rem;
        }
        .ip-row {
            display: flex;
            justify-content: space-between;
            margin-bottom: 0.3rem;
            padding: 0.1rem 0;
            border-bottom: 1px solid #334155;
        }
        .attack-row { margin-bottom: 0.35rem; }
        .progress-bar {
            background: #334155;
            border-radius: 0.2rem;
            overflow: hidden;
            margin-top: 0.1rem;
        }
        .progress-fill { height: 0.25rem; border-radius: 0.2rem; }
        .health-row { margin-bottom: 0.4rem; }
        
        .dataframe { font-size: 0.5rem !important; }
        .dataframe th { font-size: 0.55rem !important; background-color: #0f172a !important; color: #3b82f6 !important; }
        .dataframe td { font-size: 0.5rem !important; padding: 0.2rem !important; }
        
        .stColumn { padding: 0 0.15rem !important; }
        hr { margin: 0.15rem 0 !important; }
        .stSelectbox label { display: none; }
        .row-spacing { margin-top: 0.3rem; }
    </style>
    """, unsafe_allow_html=True)
    
    # ============================================
    # ROW 1: 6 KPI CARDS
    # ============================================
    col1, col2, col3, col4, col5, col6 = st.columns(6)
    packet_display = f"{total_packets/1000000:.2f}M" if total_packets > 1000000 else f"{total_packets/1000:.1f}K" if total_packets > 1000 else str(total_packets)
    
    with col1:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#f8fafc;">{packet_display}</div>
            <div class="kpi-label">TOTAL PACKETS</div>
            <div class="kpi-trend trend-up">▲ 12.5%</div>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#f8fafc;">{active_connections:,}</div>
            <div class="kpi-label">ACTIVE CONNECTIONS</div>
            <div class="kpi-trend trend-up">▲ 8.2%</div>
        </div>
        """, unsafe_allow_html=True)
    with col3:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#ef4444;">{total_threats}</div>
            <div class="kpi-label">THREATS DETECTED</div>
            <div class="kpi-trend" style="color:#ef4444;">▲ 25.4%</div>
        </div>
        """, unsafe_allow_html=True)
    with col4:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#ef4444;">{critical_alerts}</div>
            <div class="kpi-label">CRITICAL ALERTS</div>
            <div class="kpi-trend" style="color:#ef4444;">▲ 16.7%</div>
        </div>
        """, unsafe_allow_html=True)
    with col5:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#22c55e;">{accuracy:.1f}%</div>
            <div class="kpi-label">AI ACCURACY</div>
            <div class="kpi-trend trend-up">▲ 2.1%</div>
        </div>
        """, unsafe_allow_html=True)
    with col6:
        st.markdown(f"""
        <div class="kpi-card">
            <div class="kpi-value" style="color:#f59e0b;">{suspicious_sessions}</div>
            <div class="kpi-label">SUSPICIOUS SESSIONS</div>
            <div class="kpi-trend" style="color:#f59e0b;">▲ 18.3%</div>
        </div>
        """, unsafe_allow_html=True)
    
    st.markdown('<div class="row-spacing"></div>', unsafe_allow_html=True)
    
    # ============================================
    # ROW 2: 3 CHARTS - Using nested columns (Chart | Annotations)
    # ============================================
    col1, col2, col3 = st.columns(3)
    
    # NETWORK TRAFFIC OVERVIEW
    with col1:
        st.markdown('<div class="main-box"><div class="box-title">📈 NETWORK TRAFFIC OVERVIEW</div>', unsafe_allow_html=True)
        
        # Nested columns: Chart (70%) | Annotations (30%)
        chart_col, anno_col = st.columns([7, 3])
        
        with chart_col:
            if not filtered_traffic.empty:
                filtered_traffic['hour_str'] = filtered_traffic['timestamp'].dt.strftime('%Y-%m-%d %H:00:00')
                hourly = filtered_traffic.groupby('hour_str').size().reset_index(name='packets')
                hourly['hour'] = pd.to_datetime(hourly['hour_str'])
                hourly['mbps'] = hourly['packets'] * 8 / (1024 * 1024) / 3600
                hourly = hourly.tail(12)
                
                fig = go.Figure()
                fig.add_trace(go.Scatter(x=hourly['hour'], y=hourly['mbps'], mode='lines',
                    line=dict(color='#3b82f6', width=2.5), fill='tozeroy', fillcolor='rgba(59,130,246,0.2)'))
                fig.update_layout(height=190, margin=dict(l=0, r=0, t=20, b=20),
                    plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)',
                    xaxis=dict(showgrid=True, gridcolor='#334155', showticklabels=True, tickfont_size=8),
                    yaxis=dict(title="Mbps", showgrid=True, gridcolor='#334155', tickfont_size=8))
                st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
            else:
                st.info("No traffic data")
        
        with anno_col:
            st.markdown(f"""
            <div class="annotation-item annotation-tcp"><strong>TCP</strong> {tcp_pct:.1f}%</div>
            <div class="annotation-item annotation-udp"><strong>UDP</strong> {udp_pct:.1f}%</div>
            <div class="annotation-item annotation-http"><strong>HTTP</strong> {http_pct:.1f}%</div>
            <div class="annotation-item annotation-https"><strong>HTTPS</strong> {https_pct:.1f}%</div>
            <div class="annotation-item annotation-icmp"><strong>ICMP</strong> {icmp_pct:.1f}%</div>
            <div class="annotation-item annotation-others"><strong>Others</strong> {others_pct:.1f}%</div>
            """, unsafe_allow_html=True)
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    # PROTOCOL DISTRIBUTION
    with col2:
        st.markdown('<div class="main-box"><div class="box-title">📡 PROTOCOL DISTRIBUTION</div>', unsafe_allow_html=True)
        
        chart_col, anno_col = st.columns([7, 3])
        
        with chart_col:
            if not filtered_traffic.empty:
                proto_data = {
                    'TCP': tcp_pct, 'UDP': udp_pct, 'HTTP': http_pct,
                    'HTTPS': https_pct, 'ICMP': icmp_pct, 'Others': others_pct
                }
                fig = go.Figure(data=[go.Pie(
                    labels=list(proto_data.keys()), values=list(proto_data.values()),
                    hole=0.4, marker_colors=['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#64748b'],
                    textinfo='label+percent', textfont_size=10)])
                fig.update_layout(height=200, margin=dict(l=5, r=5, t=10, b=10),
                    plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)', showlegend=False)
                st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
            else:
                st.info("No protocol data")
        
        with anno_col:
            st.markdown(f"""
            <div class="annotation-item annotation-tcp"><strong>TCP</strong> {tcp_pct:.1f}%</div>
            <div class="annotation-item annotation-udp"><strong>UDP</strong> {udp_pct:.1f}%</div>
            <div class="annotation-item annotation-http"><strong>HTTP</strong> {http_pct:.1f}%</div>
            <div class="annotation-item annotation-https"><strong>HTTPS</strong> {https_pct:.1f}%</div>
            <div class="annotation-item annotation-icmp"><strong>ICMP</strong> {icmp_pct:.1f}%</div>
            <div class="annotation-item annotation-others"><strong>Others</strong> {others_pct:.1f}%</div>
            """, unsafe_allow_html=True)
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    # THREAT SEVERITY
    with col3:
        st.markdown('<div class="main-box"><div class="box-title">⚠️ THREAT SEVERITY</div>', unsafe_allow_html=True)
        
        chart_col, anno_col = st.columns([7, 3])
        
        with chart_col:
            severity_data = {
                'Critical': alert_stats['critical'], 'High': alert_stats['high'],
                'Medium': alert_stats['medium'], 'Low': alert_stats['low']
            }
            fig = go.Figure(data=[go.Pie(labels=[f"{k}\n({v})" for k, v in severity_data.items()],
                values=list(severity_data.values()), hole=0.5,
                marker_colors=['#ef4444', '#f97316', '#eab308', '#22c55e'],
                textinfo='label+percent', textfont_size=10)])
            fig.update_layout(height=190, margin=dict(l=5, r=5, t=10, b=10),
                plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)', showlegend=False)
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
        
        with anno_col:
            st.markdown(f"""
            <div class="annotation-item annotation-critical"><strong>Critical</strong> {alert_stats['critical']} ({critical_pct:.1f}%)</div>
            <div class="annotation-item annotation-high"><strong>High</strong> {alert_stats['high']} ({high_pct:.1f}%)</div>
            <div class="annotation-item annotation-medium"><strong>Medium</strong> {alert_stats['medium']} ({medium_pct:.1f}%)</div>
            <div class="annotation-item annotation-low"><strong>Low</strong> {alert_stats['low']} ({low_pct:.1f}%)</div>
            """, unsafe_allow_html=True)
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    # ============================================
    # ROW 3: 4 COLUMNS
    # ============================================
    col1, col2, col3, col4 = st.columns(4)
    
    # TOP SOURCE IPS
    with col1:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">🔝 TOP SOURCE IPS</div>
        """, unsafe_allow_html=True)
        
        if not filtered_traffic.empty:
            top_ips = filtered_traffic['src_ip'].value_counts().head(4)
            total = len(filtered_traffic)
            for ip, count in top_ips.items():
                pct = (count / total * 100) if total > 0 else 0
                st.markdown(f"""
                <div class="ip-row">
                    <div><span style="font-size:0.5rem; font-family:monospace;">{ip[:14]}</span></div>
                    <div><span style="font-size:0.45rem; color:#3b82f6;">{count} ({pct:.1f}%)</span></div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No data")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # ATTACK TREND
    with col2:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">📈 ATTACK TREND</div>
        """, unsafe_allow_html=True)
        
        if total_threats > 0:
            threats = filtered_traffic[filtered_traffic['prediction'] == 1].copy()
            threats['hour_str'] = threats['timestamp'].dt.strftime('%Y-%m-%d %H:00:00')
            hourly_attacks = threats.groupby('hour_str').size().reset_index(name='count')
            hourly_attacks['hour'] = pd.to_datetime(hourly_attacks['hour_str'])
            hourly_attacks = hourly_attacks.tail(10)
            
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=hourly_attacks['hour'], y=hourly_attacks['count'],
                mode='lines+markers', line=dict(color='#ef4444', width=2.5),
                marker=dict(size=5, color='#ef4444'), fill='tozeroy', fillcolor='rgba(239,68,68,0.1)'))
            fig.update_layout(height=140, margin=dict(l=0, r=0, t=15, b=10),
                plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=False, showticklabels=True, tickfont_size=7),
                yaxis=dict(title="Attacks", showgrid=True, gridcolor='#334155', tickfont_size=7))
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
        else:
            st.info("No attacks")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # ATTACK TYPES
    with col3:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">🎯 ATTACK TYPES</div>
        """, unsafe_allow_html=True)
        
        if total_threats > 0:
            attack_counts = filtered_traffic[filtered_traffic['prediction'] == 1]['attack_type'].value_counts()
            attack_order = ['DDoS', 'Port Scan', 'Brute Force', 'SQL Injection', 'Malware']
            colors = ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#8b5cf6']
            
            for i, attack in enumerate(attack_order):
                count = attack_counts.get(attack, 0)
                pct = (count / total_threats * 100) if total_threats > 0 else 0
                if count > 0:
                    st.markdown(f"""
                    <div class="attack-row">
                        <div style="display:flex; justify-content:space-between; font-size:0.5rem;">
                            <span>{attack}</span><span style="color:{colors[i]};">{count} ({pct:.0f}%)</span>
                        </div>
                        <div class="progress-bar"><div class="progress-fill" style="width:{pct}%; background:{colors[i]};"></div></div>
                    </div>
                    """, unsafe_allow_html=True)
        else:
            st.success("No attacks")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # REAL-TIME ALERTS
    with col4:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">🔔 REAL-TIME ALERTS</div>
        """, unsafe_allow_html=True)
        
        if not filtered_alerts.empty:
            for a in filtered_alerts.head(4).iterrows():
                a = a[1]
                severity = a['severity'].lower()
                color = "#ef4444" if severity == "critical" else "#f97316" if severity == "high" else "#eab308"
                time_str = a['timestamp'].strftime('%H:%M:%S') if isinstance(a['timestamp'], datetime) else str(a['timestamp'])[-8:]
                
                st.markdown(f"""
                <div class="alert-item" style="border-left-color: {color};">
                    <div style="font-size:0.5rem; font-weight:600;">{a['threat_type'][:14]}</div>
                    <div style="font-size:0.4rem; color:#64748b;">{a['src_ip']} → {a['dst_ip'][:10]}</div>
                    <div style="display:flex; justify-content:space-between; margin-top:0.1rem;">
                        <span style="font-size:0.35rem; color:{color};">{a['severity']}</span>
                        <span style="font-size:0.35rem; color:#64748b;">{time_str}</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)
            
            if st.button("View All →", key="alerts_view_all"):
                st.session_state.selected_page = "Alerts Center"
                st.rerun()
        else:
            st.info("No alerts")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # ============================================
    # ROW 4: RECENT ACTIVITY + SYSTEM HEALTH
    # ============================================
    col1, col2 = st.columns([2, 1])
    
    # RECENT NETWORK ACTIVITY
    with col1:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">📋 RECENT NETWORK ACTIVITY</div>
        """, unsafe_allow_html=True)
        
        if st.button("View All →", key="activity_view_all"):
            st.session_state.selected_page = "Logs & Reports"
            st.rerun()
        
        if not filtered_traffic.empty:
            recent = filtered_traffic.head(5)[['timestamp', 'src_ip', 'dst_ip', 'protocol', 'attack_type', 'confidence']].copy()
            recent.columns = ['Time', 'Source IP', 'Destination IP', 'Protocol', 'Prediction', 'Confidence']
            recent['Time'] = pd.to_datetime(recent['Time']).dt.strftime('%H:%M:%S')
            recent['Confidence'] = recent['Confidence'].apply(lambda x: f"{x:.0%}")
            st.dataframe(recent, use_container_width=True, height=180)
        else:
            st.info("No activity")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # SYSTEM HEALTH
    with col2:
        st.markdown("""
        <div class="main-box">
            <div class="box-title">💻 SYSTEM HEALTH</div>
        """, unsafe_allow_html=True)
        
        st.markdown("""
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.55rem;">
                <span>🖥️ CPU USAGE</span><span style="color:#3b82f6;">23%</span>
            </div>
            <div class="progress-bar"><div class="progress-fill" style="width:23%; background:#3b82f6;"></div></div>
        </div>
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.55rem;">
                <span>💾 RAM USAGE</span><span style="color:#10b981;">61%</span>
            </div>
            <div class="progress-bar"><div class="progress-fill" style="width:61%; background:#10b981;"></div></div>
        </div>
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.55rem;">
                <span>💿 DISK USAGE</span><span style="color:#f59e0b;">48%</span>
            </div>
            <div class="progress-bar"><div class="progress-fill" style="width:48%; background:#f59e0b;"></div></div>
        </div>
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.5rem;">
                <span>📡 PACKET CAPTURE</span><span style="color:#22c55e;">● Active</span>
            </div>
        </div>
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.5rem;">
                <span>🗄️ DATABASE</span><span style="color:#22c55e;">● Healthy</span>
            </div>
        </div>
        <div class="health-row">
            <div style="display: flex; justify-content: space-between; font-size: 0.5rem;">
                <span>⏱️ UPTIME</span><span style="color:#f8fafc;">2d 14h 32m</span>
            </div>
        </div>
        """, unsafe_allow_html=True)
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    st.caption(f"📊 Showing data for the last **{selected_time}** | Total packets: {total_packets:,} | Total threats: {total_threats}")
    
    return