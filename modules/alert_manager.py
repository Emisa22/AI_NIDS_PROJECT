"""Alert management and notification system"""

import hashlib
from datetime import datetime
import pandas as pd

class AlertManager:
    """Manage security alerts"""
    
    def __init__(self, db):
        self.db = db
    
    def generate_alert_id(self, src_ip, dst_ip, threat_type):
        """Generate unique alert ID"""
        data = f"{src_ip}{dst_ip}{threat_type}{datetime.now().timestamp()}"
        # Fixed f-string syntax
        alert_hash = hashlib.md5(data.encode()).hexdigest()[:8].upper()
        return f"ALT_{alert_hash}"
    
    def create_alert(self, src_ip, dst_ip, threat_type, confidence):
        """Create and store a new alert"""
        # Determine severity based on confidence
        if confidence > 0.95:
            severity = 'Critical'
        elif confidence > 0.85:
            severity = 'High'
        elif confidence > 0.75:
            severity = 'Medium'
        else:
            severity = 'Low'
        
        # Get recommended action
        action = self.get_recommended_action(threat_type)
        
        alert = (
            self.generate_alert_id(src_ip, dst_ip, threat_type),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            src_ip,
            dst_ip,
            threat_type,
            severity,
            confidence,
            'New',
            action,
            0
        )
        
        self.db.insert_alert(alert)
        return alert
    
    def get_recommended_action(self, threat_type):
        """Get recommended action for threat type"""
        actions = {
            'DoS': 'Implement rate limiting on source IP',
            'DDoS': 'Activate DDoS protection, notify upstream provider',
            'Port Scan': 'Block source IP for 24 hours',
            'Brute Force': 'Enable account lockout, implement MFA',
            'Malware': 'Isolate affected system, run antivirus scan',
            'Botnet': 'Block C2 domains, isolate infected host',
            'SQL Injection': 'Deploy WAF rules, patch database',
            'XSS': 'Implement CSP header, sanitize input',
            'Ransomware': 'CRITICAL: Isolate immediately, restore from backup'
        }
        return actions.get(threat_type, 'Monitor and investigate')
    
    def get_statistics(self):
        """Get alert statistics"""
        alerts_df = self.db.get_alerts()
        
        if alerts_df.empty:
            return {
                'total': 0, 'critical': 0, 'high': 0, 
                'medium': 0, 'low': 0, 'acknowledged': 0
            }
        
        return {
            'total': len(alerts_df),
            'critical': len(alerts_df[alerts_df['severity'] == 'Critical']),
            'high': len(alerts_df[alerts_df['severity'] == 'High']),
            'medium': len(alerts_df[alerts_df['severity'] == 'Medium']),
            'low': len(alerts_df[alerts_df['severity'] == 'Low']),
            'acknowledged': alerts_df['acknowledged'].sum()
        }
    
    def acknowledge(self, alert_id):
        """Acknowledge an alert"""
        self.db.acknowledge_alert(alert_id)