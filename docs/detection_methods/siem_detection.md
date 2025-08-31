# SIEM Detection and Analysis

## Overview
Security Information and Event Management (SIEM) systems are crucial for detecting, analyzing, and responding to Active Directory attacks. This document covers comprehensive SIEM implementation strategies, detection rules, and analysis techniques for AD security.

## SIEM Architecture for AD Monitoring

### 1. Data Sources Integration

#### Windows Event Logs
```yaml
# Universal Forwarder Configuration (Splunk)
[WinEventLog://Security]
disabled = false
start_from = oldest
current_only = false
checkpointInterval = 5

[WinEventLog://System] 
disabled = false
start_from = oldest

[WinEventLog://Application]
disabled = false
start_from = oldest

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = false
start_from = oldest
```

#### PowerShell Logging
```powershell
# Enable PowerShell logging via GPO
$GPOPath = "Computer Configuration\Policies\Administrative Templates\Windows Components\Windows PowerShell"

# Script Block Logging
Set-GPRegistryValue -Name "PowerShell Logging" -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ValueName "EnableScriptBlockLogging" -Type DWord -Value 1

# Module Logging  
Set-GPRegistryValue -Name "PowerShell Module Logging" -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ValueName "EnableModuleLogging" -Type DWord -Value 1
```

#### Network Traffic (via Zeek/Bro)
```bash
# Zeek configuration for AD monitoring
@load base/protocols/kerberos
@load base/protocols/ntlm
@load base/protocols/smb

# Custom script for AD traffic analysis
event kerberos_request(c: connection, msg: KRB_MSG)
{
    if (msg$msg_type == KRB_AS_REQ || msg$msg_type == KRB_TGS_REQ)
    {
        print fmt("Kerberos request: %s -> %s", c$id$orig_h, c$id$resp_h);
        # Log to SIEM
    }
}
```

### 2. Log Normalization and Parsing

#### Splunk Configuration
```conf
# transforms.conf
[windows_eventcode]
REGEX = EventCode[=:](\d+)
FORMAT = eventcode::$1

[windows_account_name]
REGEX = Account Name:\s+([^\r\n\t]+)
FORMAT = account_name::$1

[windows_logon_type]
REGEX = Logon Type:\s+(\d+)
FORMAT = logon_type::$1

# props.conf
[WinEventLog:Security]
TRANSFORMS-eventcode = windows_eventcode
TRANSFORMS-account = windows_account_name
TRANSFORMS-logontype = windows_logon_type
SHOULD_LINEMERGE = false
KV_MODE = auto
```

#### ELK Stack Configuration
```yaml
# Logstash configuration for Windows logs
input {
  beats {
    port => 5044
  }
}

filter {
  if [winlog][event_id] {
    mutate {
      add_field => { "event_code" => "%{[winlog][event_id]}" }
    }
  }
  
  if [winlog][event_id] == 4624 {
    grok {
      match => { 
        "message" => "Account Name:\s+%{DATA:account_name}\s+Account Domain:\s+%{DATA:account_domain}"
      }
    }
  }
}

output {
  elasticsearch {
    hosts => ["localhost:9200"]
    index => "winlogbeat-%{+YYYY.MM.dd}"
  }
}
```

## Critical Detection Rules

### 1. Authentication-Based Attacks

#### Password Spraying Detection
```spl
# Splunk Query
index=wineventlog EventCode=4625 
| bucket _time span=5m 
| stats dc(Account_Name) as unique_users, count as total_failures by src_ip, _time 
| where unique_users > 10 AND total_failures > 20
| eval attack_confidence = case(
    unique_users > 50, "High",
    unique_users > 25, "Medium", 
    1=1, "Low"
)
| table _time, src_ip, unique_users, total_failures, attack_confidence
```

```yaml
# Sigma Rule
title: Password Spraying Activity
id: 12345678-1234-5678-9012-123456789012
description: Detects password spraying attempts
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  timeframe: 5m
  condition: selection | count() by Source_Network_Address > 20 and selection | count(Account_Name) by Source_Network_Address > 10
falsepositives:
  - Legitimate authentication systems
level: high
```

#### Kerberoasting Detection
```spl
# Splunk - TGS Request Anomalies
index=wineventlog EventCode=4769 
| eval encryption_type = case(
    Ticket_Encryption_Type="0x17", "RC4",
    Ticket_Encryption_Type="0x12", "AES256",
    Ticket_Encryption_Type="0x11", "AES128",
    1=1, "Other"
)
| where encryption_type="RC4"
| stats count by Account_Name, Service_Name
| where count > 10
| join Account_Name [
    | inputlookup service_accounts.csv
    | fields Account_Name, is_service_account
]
| where is_service_account="true"
| eval severity = case(
    count > 50, "Critical",
    count > 20, "High",
    1=1, "Medium"
)
```

#### DCSync Detection
```spl
# Splunk - Directory Replication Abuse
index=wineventlog EventCode=4662 
| search Object_Type="domainDNS" 
| search (Access_Mask="0x100" OR Access_Mask="0x40000")
| rex field=Properties "(?<guid>1131f6a[a-d]-9c07-11d1-f79f-00c04fc2dcd2)"
| where isnotnull(guid)
| stats count, values(Object_Name) as objects by Account_Name, Computer_Name
| where count > 1
| eval alert_priority = case(
    Account_Name!="ANONYMOUS LOGON" AND match(Account_Name, "(?i)(admin|service)"), "Critical",
    Account_Name!="ANONYMOUS LOGON", "High",
    1=1, "Medium"
)
```

### 2. Lateral Movement Detection

#### Pass-the-Hash Detection
```spl
# Splunk - NTLM Authentication Anomalies
index=wineventlog EventCode=4624 Logon_Type=3 Logon_Process="NtLmSsp"
| eval source_host = case(
    isnotnull(Workstation_Name) AND Workstation_Name!="", Workstation_Name,
    1=1, src_ip
)
| stats dc(dest) as unique_targets, values(dest) as targets by Account_Name, source_host, _time
| where unique_targets > 3
| sort - unique_targets
```

#### Golden Ticket Detection
```spl
# Splunk - Suspicious Kerberos Ticket Lifetime
index=wineventlog EventCode=4768
| eval ticket_lifetime_hours = round(tonumber(Ticket_Lifetime)/3600, 2)
| where ticket_lifetime_hours > 24  # Normal max is 10 hours
| stats count, avg(ticket_lifetime_hours) as avg_lifetime by Account_Name
| where count > 1 OR avg_lifetime > 168  # 1 week
| eval confidence = case(
    avg_lifetime > 8760, "Critical",  # 1 year
    avg_lifetime > 720, "High",      # 1 month
    1=1, "Medium"
)
```

### 3. Privilege Escalation Detection

#### AS-REP Roasting Detection
```spl
# Splunk - Kerberos Pre-auth Failures
index=wineventlog EventCode=4768 Result_Code="0x19"
| stats count by Account_Name, src_ip
| where count > 5
| join Account_Name [
    | ldapsearch domain="adlab.local" filter="(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
    | fields Account_Name, pre_auth_not_required
]
| where pre_auth_not_required="true"
```

#### Mimikatz Detection
```spl
# Splunk - LSASS Process Access
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| where GrantedAccess="0x1010" OR GrantedAccess="0x1410" OR GrantedAccess="0x147a"
| stats count, values(SourceImage) as source_processes by Computer, TargetProcessId
| where count > 1 OR match(source_processes, "(?i)(mimikatz|procdump|taskmanager)")
```

### 4. Persistence Detection

#### Scheduled Tasks Creation
```spl
# Splunk - Suspicious Scheduled Tasks
index=wineventlog EventCode=4698
| rex field=Task_Content "(?<command_line><Command>.*?</Command>)"
| where match(command_line, "(?i)(powershell|cmd|rundll32|regsvr32)")
| eval suspicion_score = 0
| eval suspicion_score = case(
    match(command_line, "(?i)(encoded|bypass|hidden)"), suspicion_score + 3,
    match(command_line, "(?i)(download|iex|invoke)"), suspicion_score + 2,
    match(command_line, "(?i)(base64|gzip)"), suspicion_score + 1,
    1=1, suspicion_score
)
| where suspicion_score > 2
```

#### Registry Persistence
```spl
# Splunk - Registry Run Keys Modification
index=sysmon EventCode=13 
| where TargetObject LIKE "*\\Run\\*" OR TargetObject LIKE "*\\RunOnce\\*"
| where ProcessName!="*\\explorer.exe" AND ProcessName!="*\\winlogon.exe"
| stats count by Computer, ProcessName, TargetObject, Details
| where count > 1
```

## Advanced Analytics and Correlation

### 1. User and Entity Behavior Analytics (UEBA)

#### Baseline Establishment
```python
# Python script for behavioral baseline creation
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

def create_user_baseline(df):
    """Create behavioral baseline for users"""
    
    # Time-based features
    df['hour'] = pd.to_datetime(df['timestamp']).dt.hour
    df['day_of_week'] = pd.to_datetime(df['timestamp']).dt.dayofweek
    df['is_weekend'] = df['day_of_week'].isin([5, 6])
    
    # Aggregate by user
    user_stats = df.groupby('username').agg({
        'hour': ['mean', 'std', 'min', 'max'],
        'source_ip': 'nunique',
        'destination': 'nunique',
        'logon_type': lambda x: x.mode().iloc[0],
        'is_weekend': 'sum'
    }).reset_index()
    
    # Flatten column names
    user_stats.columns = ['_'.join(col).strip() if col[1] else col[0] for col in user_stats.columns]
    
    return user_stats

def detect_anomalies(df, baseline):
    """Detect behavioral anomalies"""
    
    features = ['hour_mean', 'source_ip_nunique', 'destination_nunique']
    
    # Train isolation forest on baseline
    iso_forest = IsolationForest(contamination=0.1, random_state=42)
    iso_forest.fit(baseline[features])
    
    # Score current behavior
    current_behavior = create_user_baseline(df)
    anomaly_scores = iso_forest.decision_function(current_behavior[features])
    current_behavior['anomaly_score'] = anomaly_scores
    current_behavior['is_anomaly'] = iso_forest.predict(current_behavior[features]) == -1
    
    return current_behavior
```

#### Splunk ML Implementation
```spl
# Splunk Machine Learning for Authentication Anomalies
| inputlookup authentication_baseline.csv
| eval _time = strptime(timestamp, "%Y-%m-%d %H:%M:%S")
| eval hour = tonumber(strftime(_time, "%H"))
| eval day_of_week = tonumber(strftime(_time, "%w"))

# Calculate user statistics
| stats avg(hour) as avg_hour, 
        stdev(hour) as stdev_hour,
        dc(src_ip) as unique_ips,
        dc(dest) as unique_destinations
  by username

# Apply to current data
| appendcols [
    search index=wineventlog EventCode=4624 earliest=-1h
    | eval hour = tonumber(strftime(_time, "%H"))
    | stats avg(hour) as current_avg_hour,
            dc(src_ip) as current_unique_ips
      by Account_Name
    | rename Account_Name as username
]

# Calculate deviation scores
| eval hour_deviation = abs(current_avg_hour - avg_hour) / stdev_hour
| eval ip_deviation = abs(current_unique_ips - unique_ips) / unique_ips
| eval total_deviation = hour_deviation + ip_deviation

# Flag anomalies
| where total_deviation > 2
| eval risk_score = case(
    total_deviation > 5, "Critical",
    total_deviation > 3, "High",
    1=1, "Medium"
)
```

### 2. Attack Chain Correlation

#### Multi-Stage Attack Detection
```spl
# Splunk - Kerberoasting to Lateral Movement Chain
| set diff [
    search index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17 earliest=-24h
    | stats count by Account_Name
    | where count > 10
    | fields Account_Name
    | rename Account_Name as kerberoast_user
] [
    search index=wineventlog EventCode=4624 Logon_Type=3 earliest=-24h
    | stats dc(dest) as lateral_targets by Account_Name
    | where lateral_targets > 3
    | fields Account_Name
    | rename Account_Name as lateral_user
] [
    search index=sysmon EventCode=10 TargetImage="*lsass.exe" earliest=-24h
    | stats count by User
    | fields User
    | rename User as credential_dump_user
]

# Correlate events by time and user
| eval attack_stage = case(
    isnotnull(kerberoast_user), "Kerberoasting",
    isnotnull(lateral_user), "Lateral Movement", 
    isnotnull(credential_dump_user), "Credential Dumping"
)
| transaction Account_Name maxspan=24h
| where eventcount > 1
| eval attack_chain_confidence = eventcount * 25
```

### 3. Threat Intelligence Integration

#### IOC Matching
```spl
# Splunk - Threat Intel Integration
| inputlookup threat_intel_hashes.csv
| join type=inner malicious_hash [
    search index=sysmon EventCode=1
    | eval process_hash = upper(coalesce(SHA256, SHA1, MD5))
    | fields _time, Computer, Image, CommandLine, process_hash
    | rename process_hash as malicious_hash
]
| eval threat_category = case(
    match(Image, "(?i)mimikatz"), "Credential Theft",
    match(CommandLine, "(?i)(dcsync|lsadump)"), "Domain Compromise",
    1=1, "Unknown"
)
| stats count by threat_category, Image, first_seen, last_seen
```

## Automated Response and Orchestration

### 1. SOAR Integration

#### Phantom Playbook Example
```python
# Phantom playbook for DCSync detection
def dcsync_response(container):
    """Automated response to DCSync detection"""
    
    # Extract IOCs
    account_name = container['data'][0]['account_name']
    source_ip = container['data'][0]['source_ip']
    
    # Disable compromised account
    phantom.act('disable user', parameters=[{
        'username': account_name,
        'domain': 'adlab.local'
    }], app='active_directory')
    
    # Block source IP
    phantom.act('block ip', parameters=[{
        'ip': source_ip,
        'direction': 'both'
    }], app='firewall')
    
    # Reset krbtgt password
    phantom.act('run script', parameters=[{
        'script_name': 'reset_krbtgt.ps1',
        'arguments': f'-Domain adlab.local'
    }], app='windows_remote_management')
    
    # Create incident ticket
    phantom.act('create ticket', parameters=[{
        'title': f'DCSync Attack - {account_name}',
        'description': f'DCSync attack detected from {source_ip}',
        'priority': 'Critical'
    }], app='servicenow')
```

### 2. Automated Enrichment

#### Context Addition
```spl
# Splunk - Automated Event Enrichment
index=wineventlog EventCode=4769
| lookup users.csv Account_Name OUTPUT department, manager, last_password_change
| lookup asset_inventory.csv Computer OUTPUT asset_owner, criticality, location
| lookup threat_intel.csv src_ip OUTPUT reputation, country, threat_score
| eval enriched_severity = case(
    department="IT" AND threat_score > 80, "Critical",
    criticality="High" AND reputation="Malicious", "High",
    1=1, "Medium"
)
| eval context = mvjoin(mvappend(
    "User: " + Account_Name + " (" + department + ")",
    "Asset: " + Computer + " (" + criticality + ")",
    "Source: " + src_ip + " (" + reputation + ")"
), " | ")
```

## Dashboard and Visualization

### 1. Executive Dashboard
```xml
<!-- Splunk Dashboard XML -->
<dashboard>
  <label>AD Security Executive Summary</label>
  <row>
    <panel>
      <title>Security Incidents (Last 24h)</title>
      <single>
        <search>
          <query>
            | savedsearch "AD_Security_Incidents" 
            | stats count 
            | eval color = case(count > 10, "red", count > 5, "yellow", 1=1, "green")
          </query>
        </search>
        <option name="colorBy">value</option>
        <option name="colorMode">block</option>
      </single>
    </panel>
    <panel>
      <title>Attack Techniques Detected</title>
      <chart>
        <search>
          <query>
            index=security_alerts 
            | stats count by attack_technique 
            | sort - count
          </query>
        </search>
        <option name="charting.chart">pie</option>
      </chart>
    </panel>
  </row>
  <row>
    <panel>
      <title>High-Risk Users</title>
      <table>
        <search>
          <query>
            | savedsearch "High_Risk_Users"
            | head 10
          </query>
        </search>
      </table>
    </panel>
    <panel>
      <title>Compromised Assets</title>
      <map>
        <search>
          <query>
            index=security_alerts status="compromised"
            | iplocation src_ip
            | stats count by Country
          </query>
        </search>
      </map>
    </panel>
  </row>
</dashboard>
```

### 2. SOC Analyst Dashboard
```json
{
  "dashboard": {
    "title": "AD Security Operations",
    "panels": [
      {
        "title": "Real-time Alerts",
        "type": "table",
        "query": "index=security_alerts | head 20",
        "refresh": "30s"
      },
      {
        "title": "Authentication Failures",
        "type": "timechart", 
        "query": "index=wineventlog EventCode=4625 | timechart count by Account_Name"
      },
      {
        "title": "Lateral Movement Heatmap",
        "type": "heatmap",
        "query": "index=wineventlog EventCode=4624 Logon_Type=3 | stats count by src_ip, dest"
      }
    ]
  }
}
```

## Performance Optimization

### 1. Search Optimization
```spl
# Optimized Splunk searches
# Use summary indexing for heavy queries
| savedsearch "Authentication_Summary" 
| eval _time = round(_time, 300)  # 5-minute buckets
| stats count, dc(Account_Name) as unique_users by _time, EventCode
| outputlookup auth_summary_5min.csv append=true

# Use data models for faster searches
| from datamodel:"Authentication"."Failed_Logon" 
| where Authentication.src != Authentication.dest
| stats count by Authentication.user, Authentication.src
```

### 2. Storage Management
```bash
# Index lifecycle management (ELK)
PUT _ilm/policy/security_logs_policy
{
  "policy": {
    "phases": {
      "hot": {
        "actions": {
          "rollover": {
            "max_size": "10GB",
            "max_age": "7d"
          }
        }
      },
      "warm": {
        "min_age": "7d",
        "actions": {
          "allocate": {
            "number_of_replicas": 0
          }
        }
      },
      "cold": {
        "min_age": "30d",
        "actions": {
          "allocate": {
            "number_of_replicas": 0
          }
        }
      },
      "delete": {
        "min_age": "365d"
      }
    }
  }
}
```

## Compliance and Reporting

### 1. Compliance Reports
```spl
# PCI DSS Requirement 8.2.3 - Password Complexity
index=wineventlog EventCode=4723 OR EventCode=4724
| eval password_age = round((now() - strptime(Password_Last_Set, "%m/%d/%Y %H:%M:%S"))/86400)
| where password_age > 90
| stats count by Account_Name, password_age
| eval compliance_status = case(password_age > 90, "Non-Compliant", 1=1, "Compliant")

# NIST 800-53 AC-2 - Account Management
index=wineventlog EventCode=4720 OR EventCode=4726 OR EventCode=4738
| eval action = case(
    EventCode=4720, "Account Created",
    EventCode=4726, "Account Deleted", 
    EventCode=4738, "Account Modified"
)
| stats count by action, Account_Name, Creator_Account
```

### 2. Risk Assessment Reports
```python
# Python script for risk calculation
def calculate_user_risk_score(user_events):
    """Calculate risk score based on user activities"""
    
    risk_score = 0
    
    # Failed authentication attempts
    failed_auths = user_events[user_events['event_code'] == 4625].shape[0]
    risk_score += min(failed_auths * 2, 20)
    
    # Privilege escalation attempts
    priv_esc = user_events[user_events['event_code'] == 4672].shape[0]
    risk_score += min(priv_esc * 5, 25)
    
    # Unusual login times
    login_hours = pd.to_datetime(user_events['timestamp']).dt.hour
    unusual_hours = login_hours[(login_hours < 7) | (login_hours > 19)].shape[0]
    risk_score += min(unusual_hours * 3, 15)
    
    # Multiple source IPs
    unique_ips = user_events['source_ip'].nunique()
    if unique_ips > 5:
        risk_score += min((unique_ips - 5) * 2, 10)
    
    return min(risk_score, 100)  # Cap at 100
```

## Integration Best Practices

### 1. API Integration
```python
# SIEM API integration example
import requests
import json

class SIEMConnector:
    def __init__(self, base_url, api_key):
        self.base_url = base_url
        self.headers = {'Authorization': f'Bearer {api_key}'}
    
    def create_alert(self, alert_data):
        """Create new security alert"""
        endpoint = f"{self.base_url}/api/v1/alerts"
        response = requests.post(endpoint, json=alert_data, headers=self.headers)
        return response.json()
    
    def search_events(self, query, time_range):
        """Search security events"""
        endpoint = f"{self.base_url}/api/v1/search"
        params = {
            'query': query,
            'start_time': time_range['start'],
            'end_time': time_range['end']
        }
        response = requests.get(endpoint, params=params, headers=self.headers)
        return response.json()

# Usage example
siem = SIEMConnector('https://siem.company.com', 'api_key_here')

# Create DCSync alert
alert = {
    'title': 'DCSync Attack Detected',
    'severity': 'Critical',
    'description': 'Unauthorized directory replication detected',
    'iocs': ['user@adlab.local', '192.168.1.100'],
    'mitre_techniques': ['T1003.006']
}

siem.create_alert(alert)
```

### 2. Webhook Integration
```python
# Webhook handler for real-time alerts
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/webhooks/security_alert', methods=['POST'])
def handle_security_alert():
    """Handle incoming security alerts"""
    
    alert_data = request.json
    
    # Validate alert
    if not all(key in alert_data for key in ['severity', 'event_type', 'timestamp']):
        return jsonify({'error': 'Missing required fields'}), 400
    
    # Route based on severity
    if alert_data['severity'] == 'Critical':
        send_to_incident_response(alert_data)
    elif alert_data['severity'] == 'High':
        create_investigation_case(alert_data)
    else:
        log_to_security_dashboard(alert_data)
    
    return jsonify({'status': 'Alert processed'}), 200

def send_to_incident_response(alert):
    """Send critical alerts to IR team"""
    # Implementation for critical alert handling
    pass
```

## References and Resources

### Documentation
1. [Splunk Security Essentials](https://docs.splunk.com/Documentation/ES)
2. [Elastic Security](https://www.elastic.co/security)
3. [Microsoft Sentinel](https://docs.microsoft.com/en-us/azure/sentinel/)
4. [IBM QRadar](https://www.ibm.com/security/security-intelligence/qradar)

### Detection Rule Repositories
1. [Sigma Rules](https://github.com/SigmaHQ/sigma)
2. [Elastic Detection Rules](https://github.com/elastic/detection-rules)
3. [Splunk Security Content](https://github.com/splunk/security_content)
4. [Azure Sentinel Rules](https://github.com/Azure/Azure-Sentinel)

### Threat Intelligence Feeds
1. [MISP Threat Intelligence](https://www.misp-project.org/)
2. [AlienVault OTX](https://otx.alienvault.com/)
3. [ThreatConnect](https://www.threatconnect.com/)
4. [Recorded Future](https://www.recordedfuture.com/)
