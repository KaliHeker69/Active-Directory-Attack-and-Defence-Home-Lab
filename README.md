# Active Directory Attack and Defense Lab

## Project Overview

This project is designed to provide hands-on experience with Active Directory (AD) security, focusing on both offensive and defensive techniques. The lab environment simulates real-world AD attacks and demonstrates various detection and mitigation strategies using SIEM logs, Event logs, Sysmon, memory forensics, and other Indicators of Compromise (IOCs).

## Objectives

- Understand common Active Directory attack vectors
- Learn to detect and analyze AD attacks using various log sources
- Develop skills in incident response and forensic analysis
- Master defensive techniques and security hardening
- Build expertise in SIEM correlation and threat hunting

## Lab Environment

### Prerequisites
- Windows Server 2019/2022 (Domain Controller)
- Windows 10/11 (Client machines)
- Kali Linux (Attacker machine)
- Splunk/ELK Stack (SIEM)
- Sysmon configuration
- Wireshark for network analysis
- Volatility for memory analysis

### Network Architecture
```
Internet
    |
[Firewall/Router]
    |
[Domain Controller] ---- [SIEM Server]
    |                        |
[Client Workstations] ---- [Kali Linux]
```

## Attack Scenarios Covered

1. **Reconnaissance and Enumeration**
2. **Initial Access**
3. **Privilege Escalation**
4. **Persistence**
5. **Credential Harvesting**
6. **Lateral Movement**
7. **Domain Dominance**
8. **Data Exfiltration**

## Detection Methods

- Windows Event Logs analysis
- Sysmon logging and monitoring
- Network traffic analysis
- Memory forensics
- SIEM correlation rules
- Threat hunting techniques
- Behavioral analysis

## Project Structure

```
ad_lab/
├── README.md
├── docs/
│   ├── project_report.md
│   ├── attack_scenarios/
│   ├── detection_methods/
│   └── tools_and_commands/
├── scripts/
│   ├── attack_scripts/
│   ├── detection_scripts/
│   └── automation/
├── configs/
│   ├── sysmon/
│   ├── siem/
│   └── gpo/
├── logs/
│   ├── samples/
│   └── analysis/
└── forensics/
    ├── memory_dumps/
    ├── disk_images/
    └── network_captures/
```

## Getting Started

1. Set up the lab environment
2. Configure logging and monitoring
3. Execute attack scenarios
4. Analyze detection capabilities
5. Document findings and improvements

## Contributing

This project is designed for educational purposes. Please ensure all activities are conducted in isolated lab environments only.

## License

This project is for educational use only. Use responsibly and ethically.
