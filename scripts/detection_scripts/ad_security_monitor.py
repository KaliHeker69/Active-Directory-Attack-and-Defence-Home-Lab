#!/usr/bin/env python3
"""
AD Security Detection Framework
Author: AD Security Lab Team
Description: Real-time detection and monitoring for Active Directory attacks
"""

import json
import time
import subprocess
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import sqlite3
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

class ADSecurityMonitor:
    def __init__(self, config_file: str = "detection_config.json"):
        self.config = self.load_config(config_file)
        self.db_connection = self.init_database()
        self.alert_threshold = self.config.get('alert_threshold', 5)
        self.monitoring_active = False
        
    def load_config(self, config_file: str) -> Dict:
        """Load configuration from JSON file"""
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            # Default configuration
            return {
                "domain_controllers": ["192.168.1.10"],
                "splunk_server": "192.168.1.30:8089",
                "email_alerts": {
                    "enabled": True,
                    "smtp_server": "smtp.company.com",
                    "smtp_port": 587,
                    "username": "alerts@company.com",
                    "password": "password",
                    "recipients": ["soc@company.com"]
                },
                "detection_rules": {
                    "kerberoasting": {
                        "enabled": True,
                        "threshold": 10,
                        "time_window": 300
                    },
                    "password_spraying": {
                        "enabled": True,
                        "threshold": 20,
                        "time_window": 300
                    },
                    "dcsync": {
                        "enabled": True,
                        "threshold": 1,
                        "time_window": 60
                    }
                }
            }
    
    def init_database(self) -> sqlite3.Connection:
        """Initialize SQLite database for storing events"""
        conn = sqlite3.connect('ad_security_events.db')
        cursor = conn.cursor()
        
        # Create events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event_type TEXT,
                source_ip TEXT,
                username TEXT,
                event_code INTEGER,
                severity TEXT,
                details TEXT,
                raw_data TEXT
            )
        ''')
        
        # Create alerts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                alert_type TEXT,
                severity TEXT,
                description TEXT,
                source_events TEXT,
                status TEXT DEFAULT 'Open'
            )
        ''')
        
        conn.commit()
        return conn
    
    def collect_windows_events(self) -> List[Dict]:
        """Collect Windows security events using PowerShell"""
        events = []
        
        # PowerShell command to collect security events
        ps_command = '''
        Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625,4648,4768,4769,4771,4662; StartTime=(Get-Date).AddMinutes(-5)} |
        Select-Object TimeCreated, Id, LevelDisplayName, Message, Properties |
        ConvertTo-Json -Depth 3
        '''
        
        try:
            result = subprocess.run(['powershell', '-Command', ps_command], 
                                  capture_output=True, text=True, timeout=60)
            
            if result.stdout:
                raw_events = json.loads(result.stdout)
                if isinstance(raw_events, dict):
                    raw_events = [raw_events]
                
                for event in raw_events:
                    parsed_event = self.parse_windows_event(event)
                    if parsed_event:
                        events.append(parsed_event)
                        
        except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception) as e:
            print(f"Error collecting Windows events: {e}")
        
        return events
    
    def parse_windows_event(self, raw_event: Dict) -> Optional[Dict]:
        """Parse raw Windows event into structured format"""
        try:
            event = {
                'timestamp': raw_event['TimeCreated'],
                'event_code': raw_event['Id'],
                'severity': raw_event['LevelDisplayName'],
                'message': raw_event['Message'],
                'properties': raw_event.get('Properties', [])
            }
            
            # Extract specific fields based on event ID
            if event['event_code'] == 4625:  # Failed logon
                event['event_type'] = 'Failed_Logon'
                event['username'] = self.extract_property(event['properties'], 5)
                event['source_ip'] = self.extract_property(event['properties'], 19)
                
            elif event['event_code'] == 4769:  # Kerberos service ticket
                event['event_type'] = 'Kerberos_TGS'
                event['username'] = self.extract_property(event['properties'], 0)
                event['service_name'] = self.extract_property(event['properties'], 1)
                event['encryption_type'] = self.extract_property(event['properties'], 8)
                
            elif event['event_code'] == 4662:  # Directory service access
                event['event_type'] = 'Directory_Access'
                event['username'] = self.extract_property(event['properties'], 1)
                event['object_name'] = self.extract_property(event['properties'], 6)
                event['access_mask'] = self.extract_property(event['properties'], 9)
                
            return event
            
        except Exception as e:
            print(f"Error parsing event: {e}")
            return None
    
    def extract_property(self, properties: List, index: int) -> str:
        """Extract property value by index"""
        try:
            return properties[index] if len(properties) > index else ""
        except (IndexError, TypeError):
            return ""
    
    def detect_kerberoasting(self, events: List[Dict]) -> Optional[Dict]:
        """Detect Kerberoasting attacks"""
        tgs_events = [e for e in events if e.get('event_type') == 'Kerberos_TGS' 
                     and e.get('encryption_type') == '0x17']  # RC4
        
        if not tgs_events:
            return None
        
        # Group by username and count requests
        user_requests = {}
        for event in tgs_events:
            username = event.get('username', '')
            if username:
                user_requests[username] = user_requests.get(username, 0) + 1
        
        # Check for threshold violations
        threshold = self.config['detection_rules']['kerberoasting']['threshold']
        suspicious_users = {user: count for user, count in user_requests.items() 
                          if count >= threshold}
        
        if suspicious_users:
            return {
                'alert_type': 'Kerberoasting',
                'severity': 'High',
                'description': f'Potential Kerberoasting detected for users: {list(suspicious_users.keys())}',
                'details': suspicious_users,
                'events': tgs_events
            }
        
        return None
    
    def detect_password_spraying(self, events: List[Dict]) -> Optional[Dict]:
        """Detect password spraying attacks"""
        failed_logons = [e for e in events if e.get('event_type') == 'Failed_Logon']
        
        if not failed_logons:
            return None
        
        # Group by source IP and count unique users
        ip_attempts = {}
        for event in failed_logons:
            source_ip = event.get('source_ip', '')
            username = event.get('username', '')
            
            if source_ip and username:
                if source_ip not in ip_attempts:
                    ip_attempts[source_ip] = {'users': set(), 'count': 0}
                
                ip_attempts[source_ip]['users'].add(username)
                ip_attempts[source_ip]['count'] += 1
        
        # Check for password spraying patterns
        threshold = self.config['detection_rules']['password_spraying']['threshold']
        suspicious_ips = {}
        
        for ip, data in ip_attempts.items():
            if len(data['users']) >= 10 and data['count'] >= threshold:
                suspicious_ips[ip] = {
                    'unique_users': len(data['users']),
                    'total_attempts': data['count']
                }
        
        if suspicious_ips:
            return {
                'alert_type': 'Password_Spraying',
                'severity': 'High',
                'description': f'Password spraying detected from IPs: {list(suspicious_ips.keys())}',
                'details': suspicious_ips,
                'events': failed_logons
            }
        
        return None
    
    def detect_dcsync(self, events: List[Dict]) -> Optional[Dict]:
        """Detect DCSync attacks"""
        directory_events = [e for e in events if e.get('event_type') == 'Directory_Access']
        
        # Look for replication rights usage
        dcsync_events = []
        for event in directory_events:
            access_mask = event.get('access_mask', '')
            object_name = event.get('object_name', '')
            
            # Check for DCSync indicators
            if ('0x100' in access_mask or '0x40000' in access_mask) and 'domainDNS' in object_name:
                dcsync_events.append(event)
        
        if dcsync_events:
            usernames = [e.get('username', '') for e in dcsync_events]
            unique_users = list(set(usernames))
            
            return {
                'alert_type': 'DCSync',
                'severity': 'Critical',
                'description': f'DCSync attack detected from users: {unique_users}',
                'details': {'users': unique_users, 'event_count': len(dcsync_events)},
                'events': dcsync_events
            }
        
        return None
    
    def detect_lateral_movement(self, events: List[Dict]) -> Optional[Dict]:
        """Detect lateral movement patterns"""
        logon_events = [e for e in events if e.get('event_type') == 'Successful_Logon' 
                       and e.get('logon_type') == '3']  # Network logon
        
        if not logon_events:
            return None
        
        # Group by username and count unique destinations
        user_movement = {}
        for event in logon_events:
            username = event.get('username', '')
            dest_host = event.get('dest_host', '')
            
            if username and dest_host:
                if username not in user_movement:
                    user_movement[username] = set()
                user_movement[username].add(dest_host)
        
        # Check for excessive lateral movement
        suspicious_users = {user: hosts for user, hosts in user_movement.items() 
                          if len(hosts) >= 5}
        
        if suspicious_users:
            return {
                'alert_type': 'Lateral_Movement',
                'severity': 'Medium',
                'description': f'Excessive lateral movement detected for users: {list(suspicious_users.keys())}',
                'details': {user: list(hosts) for user, hosts in suspicious_users.items()},
                'events': logon_events
            }
        
        return None
    
    def store_events(self, events: List[Dict]):
        """Store events in database"""
        cursor = self.db_connection.cursor()
        
        for event in events:
            cursor.execute('''
                INSERT INTO security_events 
                (timestamp, event_type, source_ip, username, event_code, severity, details, raw_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event.get('timestamp', ''),
                event.get('event_type', ''),
                event.get('source_ip', ''),
                event.get('username', ''),
                event.get('event_code', 0),
                event.get('severity', ''),
                json.dumps(event.get('details', {})),
                json.dumps(event)
            ))
        
        self.db_connection.commit()
    
    def store_alert(self, alert: Dict) -> int:
        """Store alert in database and return alert ID"""
        cursor = self.db_connection.cursor()
        
        cursor.execute('''
            INSERT INTO alerts (timestamp, alert_type, severity, description, source_events)
            VALUES (?, ?, ?, ?, ?)
        ''', (
            datetime.now().isoformat(),
            alert['alert_type'],
            alert['severity'],
            alert['description'],
            json.dumps([e.get('id') for e in alert.get('events', [])])
        ))
        
        self.db_connection.commit()
        return cursor.lastrowid
    
    def send_email_alert(self, alert: Dict):
        """Send email alert to SOC team"""
        if not self.config['email_alerts']['enabled']:
            return
        
        try:
            smtp_config = self.config['email_alerts']
            
            msg = MIMEMultipart()
            msg['From'] = smtp_config['username']
            msg['To'] = ', '.join(smtp_config['recipients'])
            msg['Subject'] = f"[AD SECURITY ALERT] {alert['alert_type']} - {alert['severity']}"
            
            body = f"""
AD Security Alert Detected

Alert Type: {alert['alert_type']}
Severity: {alert['severity']}
Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Description:
{alert['description']}

Details:
{json.dumps(alert.get('details', {}), indent=2)}

Please investigate immediately.

--
AD Security Monitoring System
            """
            
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(smtp_config['smtp_server'], smtp_config['smtp_port'])
            server.starttls()
            server.login(smtp_config['username'], smtp_config['password'])
            server.send_message(msg)
            server.quit()
            
            print(f"Email alert sent for {alert['alert_type']}")
            
        except Exception as e:
            print(f"Failed to send email alert: {e}")
    
    def generate_detection_report(self) -> Dict:
        """Generate detection statistics report"""
        cursor = self.db_connection.cursor()
        
        # Get alert statistics
        cursor.execute('''
            SELECT alert_type, severity, COUNT(*) as count
            FROM alerts
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY alert_type, severity
        ''')
        
        alert_stats = cursor.fetchall()
        
        # Get event statistics
        cursor.execute('''
            SELECT event_type, COUNT(*) as count
            FROM security_events
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY event_type
        ''')
        
        event_stats = cursor.fetchall()
        
        return {
            'report_time': datetime.now().isoformat(),
            'alert_statistics': [{'type': row[0], 'severity': row[1], 'count': row[2]} 
                               for row in alert_stats],
            'event_statistics': [{'type': row[0], 'count': row[1]} 
                               for row in event_stats],
            'total_alerts_24h': sum(row[2] for row in alert_stats),
            'total_events_24h': sum(row[1] for row in event_stats)
        }
    
    def run_continuous_monitoring(self):
        """Run continuous monitoring loop"""
        print("Starting AD Security Monitoring...")
        print(f"Monitoring interval: {self.config.get('monitoring_interval', 60)} seconds")
        
        self.monitoring_active = True
        
        try:
            while self.monitoring_active:
                print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Collecting events...")
                
                # Collect events
                events = self.collect_windows_events()
                
                if events:
                    print(f"Collected {len(events)} events")
                    
                    # Store events
                    self.store_events(events)
                    
                    # Run detection algorithms
                    detections = [
                        self.detect_kerberoasting(events),
                        self.detect_password_spraying(events),
                        self.detect_dcsync(events),
                        self.detect_lateral_movement(events)
                    ]
                    
                    # Process alerts
                    for detection in detections:
                        if detection:
                            print(f"ALERT: {detection['alert_type']} - {detection['severity']}")
                            print(f"Description: {detection['description']}")
                            
                            # Store alert
                            alert_id = self.store_alert(detection)
                            
                            # Send notifications
                            if detection['severity'] in ['High', 'Critical']:
                                self.send_email_alert(detection)
                
                else:
                    print("No new events collected")
                
                # Wait for next interval
                time.sleep(self.config.get('monitoring_interval', 60))
                
        except KeyboardInterrupt:
            print("\nMonitoring stopped by user")
        except Exception as e:
            print(f"Monitoring error: {e}")
        finally:
            self.monitoring_active = False
            self.db_connection.close()

def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description="AD Security Detection Framework")
    parser.add_argument('--config', default='detection_config.json', 
                       help='Configuration file path')
    parser.add_argument('--mode', choices=['monitor', 'report'], default='monitor',
                       help='Operation mode')
    parser.add_argument('--interval', type=int, default=60,
                       help='Monitoring interval in seconds')
    
    args = parser.parse_args()
    
    # Initialize monitor
    monitor = ADSecurityMonitor(args.config)
    
    if args.mode == 'monitor':
        # Override monitoring interval if specified
        monitor.config['monitoring_interval'] = args.interval
        monitor.run_continuous_monitoring()
    
    elif args.mode == 'report':
        report = monitor.generate_detection_report()
        print("\nAD Security Detection Report")
        print("=" * 40)
        print(f"Report Time: {report['report_time']}")
        print(f"Total Alerts (24h): {report['total_alerts_24h']}")
        print(f"Total Events (24h): {report['total_events_24h']}")
        
        if report['alert_statistics']:
            print("\nAlert Statistics:")
            for alert in report['alert_statistics']:
                print(f"  {alert['type']} ({alert['severity']}): {alert['count']}")
        
        if report['event_statistics']:
            print("\nEvent Statistics:")
            for event in report['event_statistics']:
                print(f"  {event['type']}: {event['count']}")

if __name__ == "__main__":
    main()
