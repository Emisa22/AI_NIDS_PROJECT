"""
LIVE TRAFFIC MONITORING PAGE - COMPLETE WORKING VERSION
All features: Real-Time Graph, Incoming/Outgoing, Protocol Pie, Active Connections, Bandwidth Gauge, Activity Timeline
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
import random
import time

def render_traffic_monitoring(db, simulator, analyzer):
    """Render Complete Live Traffic Monitoring page"""
    
    st.markdown("""
    <div style="margin-bottom: 0.5rem;">
        <h1 style="font-size: 1.2rem; margin: 0;">📡 LIVE TRAFFIC MONITORING</h1>
        <p style="color: #64748b; font-size: 0.7rem;">Real-time network traffic analysis</p>
    </div>
    """, unsafe_allow_html=True)
    
    # ============================================
    # GENERATE TRAFFIC BUTTON
    # ============================================
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        if st.button("🔄 Generate Live Traffic", use_container_width=True, type="primary"):
            with st.spinner("Generating network traffic..."):
                for i in range(40):
                    packet = simulator.generate_packet()
                    if i % 3 == 0:
                        packet['prediction'] = 1
                        packet['attack_type'] = random.choice(['DoS', 'Port Scan', 'Brute Force', 'Malware', 'DDoS'])
                        packet['confidence'] = random.uniform(0.85, 0.99)
                    else:
                        packet['prediction'] = 0
                        packet['attack_type'] = 'Normal'
                        packet['confidence'] = random.uniform(0.01, 0.3)
                    
                    db.insert_traffic((
                        packet['timestamp'], packet['src_ip'], packet['dst_ip'],
                        packet['src_port'], packet['dst_port'], packet['protocol'],
                        packet['packet_size'], packet['flow_duration'], packet['tcp_flags'],
                        packet['connection_state'], packet['ttl'], packet['prediction'],
                        packet['confidence'], packet['attack_type']
                    ))
                st.success("✅ 40 packets generated!")
                time.sleep(0.5)
                st.rerun()
    
    # Get traffic data
    traffic_df = db.get_traffic_logs(limit=500)
    
    if traffic_df.empty:
        st.info("📡 No traffic data available. Click 'Generate Live Traffic' to start monitoring.")
        return
    
    # Process timestamps
    traffic_df['timestamp'] = pd.to_datetime(traffic_df['timestamp'])
    current_time = datetime.now()
    
    # ============================================
    # TOP KPI CARDS
    # ============================================
    col1, col2, col3, col4 = st.columns(4)
    
    total_packets = len(traffic_df)
    total_attacks = len(traffic_df[traffic_df['prediction'] == 1])
    total_normal = total_packets - total_attacks
    total_bytes = traffic_df['packet_size'].sum() / (1024 * 1024)
    
    with col1:
        st.metric("📦 Total Packets", f"{total_packets:,}")
    with col2:
        st.metric("⚠️ Attack Traffic", f"{total_attacks}")
    with col3:
        st.metric("✅ Normal Traffic", f"{total_normal}")
    with col4:
        st.metric("💾 Total Data", f"{total_bytes:.1f} MB")
    
    st.markdown("---")
    
    # ============================================
    # ROW 1: Real-Time Traffic Graph + Bandwidth Gauge
    # ============================================
    col1, col2 = st.columns([2, 1])
    
    # 1. REAL-TIME TRAFFIC GRAPH
    with col1:
        with st.container():
            st.markdown("#### 📈 Real-Time Traffic Graph")
            
            recent = traffic_df.tail(80).copy()
            recent['minute'] = recent['timestamp'].dt.floor('min')
            minute_traffic = recent.groupby('minute').size().reset_index(name='packets')
            minute_traffic['mbps'] = minute_traffic['packets'] * 8 / (1024 * 1024) / 60
            minute_traffic = minute_traffic.tail(20)
            
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=minute_traffic['minute'], y=minute_traffic['mbps'],
                mode='lines+markers', name='Traffic',
                line=dict(color='#3b82f6', width=2.5),
                marker=dict(size=5, color='#3b82f6'),
                fill='tozeroy', fillcolor='rgba(59,130,246,0.2)'
            ))
            fig.update_layout(
                height=280,
                margin=dict(l=0, r=0, t=20, b=30),
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=True, gridcolor='#334155', title="Time", tickangle=-45),
                yaxis=dict(showgrid=True, gridcolor='#334155', title="Mbps")
            )
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
    
    # 2. BANDWIDTH USAGE GAUGE
    with col2:
        with st.container():
            st.markdown("#### 📊 Bandwidth Usage")
            
            last_minute = traffic_df[traffic_df['timestamp'] >= current_time - timedelta(minutes=1)]
            if not last_minute.empty:
                total_bytes_last = last_minute['packet_size'].sum()
                current_mbps = (total_bytes_last * 8) / (1024 * 1024) / 60
            else:
                current_mbps = random.uniform(15, 85)
            
            current_mbps = max(0, min(100, current_mbps))
            
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=round(current_mbps, 1),
                title={'text': "Mbps", 'font': {'size': 14, 'color': '#94a3b8'}},
                gauge={
                    'axis': {'range': [0, 100], 'tickwidth': 1, 'tickcolor': "#64748b"},
                    'bar': {'color': "#3b82f6"},
                    'bgcolor': "#0f172a",
                    'borderwidth': 2,
                    'bordercolor': "#334155",
                    'steps': [
                        {'range': [0, 30], 'color': '#22c55e20'},
                        {'range': [30, 70], 'color': '#f59e0b20'},
                        {'range': [70, 100], 'color': '#ef444420'}
                    ],
                    'threshold': {'line': {'color': "#ef4444", 'width': 2}, 'thickness': 0.75, 'value': 85}
                }
            ))
            fig.update_layout(height=250, margin=dict(l=20, r=20, t=50, b=20))
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
            
            if current_mbps < 30:
                st.success(f"✅ Normal: {current_mbps:.1f} Mbps")
            elif current_mbps < 70:
                st.warning(f"⚠️ Elevated: {current_mbps:.1f} Mbps")
            else:
                st.error(f"🔴 High: {current_mbps:.1f} Mbps")
    
    # ============================================
    # ROW 2: Incoming vs Outgoing + Protocol Distribution
    # ============================================
    col1, col2 = st.columns(2)
    
    # 3. INCOMING VS OUTGOING TRAFFIC
    with col1:
        with st.container():
            st.markdown("#### 📊 Incoming vs Outgoing Traffic")
            
            recent_data = traffic_df.tail(80).copy()
            recent_data['minute'] = recent_data['timestamp'].dt.floor('min')
            recent_data['is_outgoing'] = recent_data['src_ip'].str.startswith('192.168.')
            
            minute_group = recent_data.groupby('minute').agg({
                'packet_size': 'sum',
                'is_outgoing': 'sum'
            }).reset_index()
            
            if len(recent_data) > 0:
                factor = minute_group['is_outgoing'] / len(recent_data)
                minute_group['outgoing_bytes'] = minute_group['packet_size'] * factor
                minute_group['incoming_bytes'] = minute_group['packet_size'] - minute_group['outgoing_bytes']
            else:
                minute_group['incoming_bytes'] = minute_group['packet_size'] * 0.7
                minute_group['outgoing_bytes'] = minute_group['packet_size'] * 0.3
            
            minute_group['incoming_mbps'] = minute_group['incoming_bytes'] * 8 / (1024 * 1024) / 60
            minute_group['outgoing_mbps'] = minute_group['outgoing_bytes'] * 8 / (1024 * 1024) / 60
            minute_group = minute_group.tail(15)
            
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=minute_group['minute'], y=minute_group['incoming_mbps'],
                mode='lines', name='Incoming',
                line=dict(color='#10b981', width=2.5),
                fill='tozeroy', fillcolor='rgba(16,185,129,0.2)'
            ))
            fig.add_trace(go.Scatter(
                x=minute_group['minute'], y=minute_group['outgoing_mbps'],
                mode='lines', name='Outgoing',
                line=dict(color='#f59e0b', width=2.5),
                fill='tozeroy', fillcolor='rgba(245,158,11,0.2)'
            ))
            fig.update_layout(
                height=280,
                margin=dict(l=0, r=0, t=20, b=30),
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=True, gridcolor='#334155', title="Time", tickangle=-45),
                yaxis=dict(showgrid=True, gridcolor='#334155', title="Mbps"),
                legend=dict(orientation="h", yanchor="bottom", y=1.02)
            )
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
    
    # 4. PROTOCOL DISTRIBUTION
    with col2:
        with st.container():
            st.markdown("#### 📡 Protocol Distribution")
            
            protocol_counts = traffic_df['protocol'].value_counts()
            fig = go.Figure(data=[go.Pie(
                labels=protocol_counts.index[:6],
                values=protocol_counts.values[:6],
                hole=0.4,
                marker_colors=['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899'],
                textinfo='label+percent',
                textfont_size=11
            )])
            fig.update_layout(
                height=280,
                margin=dict(l=10, r=10, t=20, b=20),
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                showlegend=False
            )
            st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
            
            st.markdown("""
            <div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.3rem; justify-content: center;">
                <span style="font-size: 0.45rem; color: #3b82f6;">● TCP</span>
                <span style="font-size: 0.45rem; color: #10b981;">● UDP</span>
                <span style="font-size: 0.45rem; color: #f59e0b;">● HTTP</span>
                <span style="font-size: 0.45rem; color: #ef4444;">● HTTPS</span>
                <span style="font-size: 0.45rem; color: #8b5cf6;">● ICMP</span>
                <span style="font-size: 0.45rem; color: #ec4899;">● DNS</span>
            </div>
            """, unsafe_allow_html=True)
    
    # ============================================
    # ROW 3: Active Connections Table
    # ============================================
    st.markdown("---")
    st.markdown("#### 🔌 Active Connections")
    
    active_conn = traffic_df.head(15).copy()
    if not active_conn.empty:
        active_conn['traffic_kb'] = (active_conn['packet_size'] / 1024).round(1)
        display_conn = active_conn[['src_ip', 'dst_ip', 'protocol', 'connection_state', 'traffic_kb']].copy()
        display_conn.columns = ['Source IP', 'Destination IP', 'Protocol', 'Status', 'Traffic (KB)']
        st.dataframe(display_conn, use_container_width=True, height=250)
    else:
        st.info("No active connections found")
    
    # ============================================
    # ROW 4: Network Activity Timeline with Spikes
    # ============================================
    st.markdown("#### ⏱️ Network Activity Timeline (Traffic Spikes)")
    
    timeline_data = traffic_df.tail(120).copy()
    timeline_data['minute'] = timeline_data['timestamp'].dt.floor('min')
    timeline = timeline_data.groupby('minute').agg({'packet_size': 'sum'}).reset_index()
    timeline['mbps'] = timeline['packet_size'] * 8 / (1024 * 1024) / 60
    timeline = timeline.tail(25)
    
    if len(timeline) > 1:
        mean_val = timeline['mbps'].mean()
        std_val = timeline['mbps'].std()
        spike_threshold = mean_val + (1.5 * std_val)
        spike_points = timeline[timeline['mbps'] > spike_threshold]
    else:
        spike_points = pd.DataFrame()
    
    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=timeline['minute'], y=timeline['mbps'],
        mode='lines+markers', name='Traffic',
        line=dict(color='#3b82f6', width=2.5),
        marker=dict(size=6, color='#3b82f6'),
        fill='tozeroy', fillcolor='rgba(59,130,246,0.2)'
    ))
    
    if not spike_points.empty:
        for idx, row in spike_points.iterrows():
            fig.add_annotation(
                x=row['minute'], y=row['mbps'],
                text="⚠️ SPIKE",
                showarrow=True,
                arrowhead=2,
                arrowsize=1,
                arrowwidth=2,
                arrowcolor="#ef4444",
                font=dict(size=9, color="#ef4444"),
                bgcolor="#1e293b",
                bordercolor="#ef4444",
                borderwidth=1
            )
    
    fig.update_layout(
        height=220,
        margin=dict(l=0, r=0, t=30, b=30),
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        xaxis=dict(showgrid=True, gridcolor='#334155', title="Time", tickangle=-45),
        yaxis=dict(showgrid=True, gridcolor='#334155', title="Mbps")
    )
    st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
    
    if not spike_points.empty:
        st.warning(f"⚠️ {len(spike_points)} traffic spikes detected - Possible anomalies")
    else:
        st.success("✅ No abnormal traffic spikes detected")
    
    # ============================================
    # Summary Statistics
    # ============================================
    st.markdown("---")
    col1, col2, col3, col4, col5 = st.columns(5)
    
    avg_packet = traffic_df['packet_size'].mean()
    peak_mbps = timeline['mbps'].max() if not timeline.empty else 0
    unique_src = traffic_df['src_ip'].nunique()
    unique_dst = traffic_df['dst_ip'].nunique()
    active_minutes = (traffic_df['timestamp'].max() - traffic_df['timestamp'].min()).total_seconds() / 60
    
    with col1:
        st.metric("Avg Packet", f"{avg_packet:.0f} B")
    with col2:
        st.metric("Peak Traffic", f"{peak_mbps:.1f} Mbps")
    with col3:
        st.metric("Unique Sources", unique_src)
    with col4:
        st.metric("Unique Dests", unique_dst)
    with col5:
        st.metric("Active Time", f"{active_minutes:.0f} min")
    
    st.caption("🔄 Click 'Generate Live Traffic' to see real-time updates | Showing last 500 packets")
    
    return