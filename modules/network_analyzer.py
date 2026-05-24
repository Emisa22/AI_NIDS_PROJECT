"""Network traffic analysis utilities"""

import pandas as pd
import numpy as np

class NetworkAnalyzer:
    """Analyze network traffic patterns"""
    
    def get_protocol_distribution(self, df):
        """Get protocol distribution"""
        if df.empty:
            return {}
        return df['protocol'].value_counts().to_dict()
    
    def get_top_ips(self, df, column='src_ip', n=10):
        """Get top IP addresses"""
        if df.empty:
            return {}
        return df[column].value_counts().head(n).to_dict()
    
    def get_top_ports(self, df, n=10):
        """Get most active ports"""
        if df.empty:
            return {'source': {}, 'destination': {}}
        
        return {
            'source': df['src_port'].value_counts().head(n).to_dict(),
            'destination': df['dst_port'].value_counts().head(n).to_dict()
        }
    
    def calculate_metrics(self, df):
        """Calculate network metrics"""
        if df.empty:
            return {
                'total_packets': 0,
                'total_bytes': 0,
                'avg_packet_size': 0,
                'unique_src_ips': 0,
                'unique_dst_ips': 0,
                'attack_percentage': 0
            }
        
        attacks = len(df[df['prediction'] == 1])
        
        return {
            'total_packets': len(df),
            'total_bytes': df['packet_size'].sum(),
            'avg_packet_size': df['packet_size'].mean(),
            'unique_src_ips': df['src_ip'].nunique(),
            'unique_dst_ips': df['dst_ip'].nunique(),
            'attack_percentage': (attacks / len(df)) * 100 if len(df) > 0 else 0
        }
    
    def get_traffic_trend(self, df):
        """Get traffic trend over time"""
        if df.empty:
            return pd.DataFrame()
        
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['minute'] = df['timestamp'].dt.floor('min')
        trend = df.groupby('minute').size().reset_index(name='count')
        return trend