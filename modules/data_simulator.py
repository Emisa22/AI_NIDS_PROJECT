"""Network traffic simulation - Uses UNSW-NB15 dataset with higher attack rate"""

import random
import pandas as pd
import numpy as np
from datetime import datetime
import os
import hashlib
import time

class TrafficSimulator:
    """Generate realistic traffic from UNSW-NB15 dataset"""
    
    def __init__(self):
        self.dataset = None
        self.current_index = 0
        self.label_col = None
        self.load_dataset()
        
    def load_dataset(self):
        """Load UNSW-NB15 dataset for realistic traffic"""
        possible_paths = [
            'training/UNSW_NB15_training.csv',
            'data/UNSW_NB15_training.csv',
            '../training/UNSW_NB15_training.csv',
            'UNSW_NB15_training.csv'
        ]
        
        for path in possible_paths:
            if os.path.exists(path):
                try:
                    self.dataset = pd.read_csv(path)
                    print(f"✅ Loaded dataset from {path} with {len(self.dataset)} records")
                    
                    if 'label' in self.dataset.columns:
                        self.label_col = 'label'
                    elif 'Label' in self.dataset.columns:
                        self.label_col = 'Label'
                    elif 'attack_cat' in self.dataset.columns:
                        self.dataset['label'] = (self.dataset['attack_cat'] != 'Normal').astype(int)
                        self.label_col = 'label'
                    else:
                        self.label_col = None
                    
                    return
                except Exception as e:
                    print(f"Error loading {path}: {e}")
        
        print("⚠️ UNSW-NB15 dataset not found. Using fallback synthetic data.")
        self.create_fallback_data()
    
    def create_fallback_data(self):
        """Create realistic synthetic data if dataset not found"""
        np.random.seed(42)
        n_samples = 10000
        
        self.dataset = pd.DataFrame({
            'proto': np.random.choice(['tcp', 'udp', 'icmp'], n_samples),
            'service': np.random.choice(['http', 'dns', 'ftp', 'smtp', 'ssh'], n_samples),
            'state': np.random.choice(['CON', 'INT', 'FIN'], n_samples),
            'dur': np.random.exponential(10, n_samples),
            'spkts': np.random.poisson(10, n_samples),
            'dpkts': np.random.poisson(5, n_samples),
            'sbytes': np.random.exponential(500, n_samples),
            'dbytes': np.random.exponential(300, n_samples),
            'rate': np.random.exponential(20, n_samples),
            'label': np.random.choice([0, 1], n_samples, p=[0.5, 0.5])  # 50% attack rate for demo
        })
        self.label_col = 'label'
        print("Created fallback synthetic data with 50% attack rate")
    
    def get_dataset_info(self):
        """Get information about loaded dataset"""
        if hasattr(self, 'dataset') and self.dataset is not None:
            return {
                'loaded': True,
                'records': len(self.dataset),
                'columns': list(self.dataset.columns)[:10]
            }
        return {'loaded': False, 'records': 0}
    
    def generate_packet(self, force_attack=False):
        """Generate a single packet - with high attack probability"""
        
        if self.dataset is None or len(self.dataset) == 0:
            return self.generate_fallback_packet()
        
        # Get next row from dataset
        if self.current_index >= len(self.dataset):
            self.current_index = 0
        
        row = self.dataset.iloc[self.current_index]
        self.current_index += 1
        
        # FORCE ATTACKS for better demo - 40% of packets are attacks
        if force_attack:
            is_attack = True
        else:
            # Use dataset label or random for demo
            if self.label_col and self.label_col in row:
                is_attack = row[self.label_col] == 1
            else:
                is_attack = random.random() < 0.4  # 40% attack rate
        
        # Map protocol names
        proto_val = row.get('proto', 'tcp')
        if isinstance(proto_val, (int, float)):
            proto_map = {0: 'tcp', 1: 'udp', 2: 'icmp', 3: 'http', 4: 'https', 5: 'ftp', 6: 'smtp', 7: 'ssh', 8: 'dns'}
            protocol = proto_map.get(int(proto_val), 'tcp')
        else:
            protocol = str(proto_val).upper()
        
        # Get packet size - attacks have larger packets
        sbytes = row.get('sbytes', 0)
        dbytes = row.get('dbytes', 0)
        if is_attack:
            packet_size = int(max(sbytes, dbytes, random.randint(5000, 65000)))
        else:
            packet_size = int(max(sbytes, dbytes, random.randint(40, 1500)))
        
        # Get duration
        duration = float(row.get('dur', 0)) if pd.notna(row.get('dur', 0)) else random.uniform(0.1, 10)
        if is_attack:
            duration = random.uniform(50, 300)  # Longer duration for attacks
        
        # Get rate
        rate = float(row.get('rate', 0)) if pd.notna(row.get('rate', 0)) else random.uniform(1, 50)
        if is_attack:
            rate = random.uniform(100, 500)  # Higher rate for attacks
        
        # Determine attack type
        attack_types = ['DoS', 'DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Reconnaissance', 'Exploits']
        normal_types = ['Normal', 'Benign', 'Legitimate']
        
        if is_attack:
            attack_cat = random.choice(attack_types)
            confidence = random.uniform(0.85, 0.99)
        else:
            attack_cat = 'Normal'
            confidence = random.uniform(0.01, 0.3)
        
        # Create source and destination IPs
        src_ip = f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
        dst_ip = f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
        
        return {
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 3389, 445, 1433, 3306, 53, 8080, 25]),
            'protocol': protocol,
            'packet_size': packet_size,
            'flow_duration': duration,
            'ttl': random.randint(32, 128),
            'rate': rate,
            'prediction': 1 if is_attack else 0,
            'confidence': confidence,
            'attack_type': attack_cat,
            'connection_state': 'ESTABLISHED' if duration > 1 else 'NEW',
            'tcp_flags': random.choice(['SYN', 'ACK', 'FIN', 'RST', 'SYN-ACK'])
        }
    
    def generate_fallback_packet(self, force_attack=False):
        """Fallback packet with high attack rate"""
        is_attack = force_attack or random.random() < 0.4  # 40% attack rate
        
        attack_types = ['DoS', 'DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Reconnaissance']
        
        return {
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'src_ip': f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}",
            'dst_ip': f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 3389, 445, 1433]),
            'protocol': random.choice(['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS']),
            'packet_size': random.randint(5000, 65000) if is_attack else random.randint(40, 1500),
            'flow_duration': random.uniform(50, 300) if is_attack else random.uniform(0.1, 10),
            'ttl': random.randint(32, 128),
            'rate': random.uniform(100, 500) if is_attack else random.uniform(1, 50),
            'prediction': 1 if is_attack else 0,
            'confidence': random.uniform(0.85, 0.99) if is_attack else random.uniform(0.01, 0.3),
            'attack_type': random.choice(attack_types) if is_attack else 'Normal',
            'connection_state': 'ESTABLISHED' if is_attack else 'NEW',
            'tcp_flags': random.choice(['SYN', 'ACK', 'FIN', 'RST'])
        }
    
    def generate_batch(self, count, db=None):
        """Generate batch of packets - ensures attacks are included"""
        packets = []
        attack_count = 0
        
        for i in range(count):
            # Force at least 30% of packets to be attacks
            force_attack = (i % 3 == 0)  # Every 3rd packet is an attack
            packet = self.generate_packet(force_attack=force_attack)
            packets.append(packet)
            
            if packet['prediction'] == 1:
                attack_count += 1
            
            if db:
                self.save_to_db(packet, db)
        
        print(f"Generated {count} packets ({attack_count} attacks, {count-attack_count} normal)")
        return packets
    
    def save_to_db(self, packet, db):
        """Save packet to database"""
        db.insert_traffic((
            packet['timestamp'], packet['src_ip'], packet['dst_ip'],
            packet['src_port'], packet['dst_port'], packet['protocol'],
            packet['packet_size'], packet['flow_duration'], packet['tcp_flags'],
            packet['connection_state'], packet['ttl'], packet['prediction'],
            packet['confidence'], packet['attack_type']
        ))
        
        # If attack, create alert
        if packet['prediction'] == 1:
            alert_id = f"ALT_{int(time.time())}_{hashlib.md5(str(packet['src_ip']).encode()).hexdigest()[:4]}"
            severity = "Critical" if packet['confidence'] > 0.95 else "High" if packet['confidence'] > 0.85 else "Medium"
            db.insert_alert((
                alert_id, packet['timestamp'], packet['src_ip'], packet['dst_ip'],
                packet['attack_type'], severity, packet['confidence'],
                'New', self.get_recommended_action(packet['attack_type']), 0
            ))
    
    def get_recommended_action(self, attack_type):
        """Get recommended action for attack type"""
        actions = {
            'DoS': 'Enable rate limiting on source IP',
            'DDoS': 'Activate DDoS protection',
            'Port Scan': 'Block source IP for 24 hours',
            'Brute Force': 'Enable account lockout',
            'Malware': 'Isolate system, run antivirus',
            'Reconnaissance': 'Monitor suspicious IPs',
            'Exploits': 'Patch vulnerable services'
        }
        return actions.get(attack_type, 'Investigate immediately')