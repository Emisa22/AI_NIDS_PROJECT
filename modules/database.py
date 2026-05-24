"""Database management for logging attacks and traffic"""

import sqlite3
import pandas as pd
from datetime import datetime
import threading

class DatabaseManager:
    """Thread-safe SQLite database manager"""
    
    def __init__(self, db_path='data/nids_soc.db'):
        self.db_path = db_path
        self.init_tables()
    
    def get_connection(self):
        """Get database connection"""
        return sqlite3.connect(self.db_path, check_same_thread=False)
    
    def init_tables(self):
        """Initialize all required tables"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Traffic logs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                packet_size INTEGER,
                flow_duration REAL,
                tcp_flags TEXT,
                connection_state TEXT,
                ttl INTEGER,
                prediction INTEGER,
                confidence REAL,
                attack_type TEXT
            )
        ''')
        
        # Alerts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                threat_type TEXT,
                severity TEXT,
                confidence REAL,
                status TEXT,
                recommended_action TEXT,
                acknowledged INTEGER DEFAULT 0
            )
        ''')
        
        # Attack logs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS attack_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                attack_type TEXT,
                severity TEXT,
                confidence REAL,
                risk_score REAL
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def insert_traffic(self, data):
        """Insert traffic log"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO traffic_logs 
            (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, 
             packet_size, flow_duration, tcp_flags, connection_state, ttl, 
             prediction, confidence, attack_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', data)
        conn.commit()
        conn.close()
    
    def insert_alert(self, alert):
        """Insert alert"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO alerts 
            (alert_id, timestamp, src_ip, dst_ip, threat_type, severity, 
             confidence, status, recommended_action, acknowledged)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', alert)
        conn.commit()
        conn.close()
    
    def get_traffic_logs(self, limit=500):
        """Get recent traffic logs"""
        conn = self.get_connection()
        df = pd.read_sql_query(f"SELECT * FROM traffic_logs ORDER BY timestamp DESC LIMIT {limit}", conn)
        conn.close()
        return df
    
    def get_alerts(self, limit=100):
        """Get recent alerts"""
        conn = self.get_connection()
        df = pd.read_sql_query(f"SELECT * FROM alerts ORDER BY timestamp DESC LIMIT {limit}", conn)
        conn.close()
        return df
    
    def get_attack_stats(self):
        """Get attack statistics"""
        conn = self.get_connection()
        df = pd.read_sql_query('''
            SELECT attack_type, COUNT(*) as count, AVG(confidence) as avg_confidence
            FROM attack_logs 
            GROUP BY attack_type 
            ORDER BY count DESC
        ''', conn)
        conn.close()
        return df
    
    def acknowledge_alert(self, alert_id):
        """Mark alert as acknowledged"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET acknowledged = 1 WHERE alert_id = ?", (alert_id,))
        conn.commit()
        conn.close()
    
    def clear_old_logs(self, days=7):
        """Clear logs older than specified days"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(f"DELETE FROM traffic_logs WHERE timestamp < datetime('now', '-{days} days')")
        cursor.execute(f"DELETE FROM alerts WHERE timestamp < datetime('now', '-{days} days')")
        conn.commit()
        conn.close()