# Lab Setup and Configuration Guide

## Overview
This guide provides step-by-step instructions for setting up a comprehensive Active Directory attack and defense laboratory environment. The lab simulates a realistic enterprise network with proper logging, monitoring, and security controls.

## Hardware Requirements

### Minimum Requirements
- **CPU**: 8 cores (Intel i7 or AMD Ryzen 7)
- **RAM**: 32GB DDR4
- **Storage**: 500GB SSD
- **Network**: Gigabit Ethernet

### Recommended Requirements
- **CPU**: 12+ cores (Intel i9 or AMD Ryzen 9)
- **RAM**: 64GB+ DDR4
- **Storage**: 1TB+ NVMe SSD
- **Network**: Gigabit Ethernet with isolated VLAN capability

## Virtual Infrastructure Setup

### Hypervisor Selection
```bash
# VMware Workstation/ESXi (Recommended)
# VirtualBox (Budget option)
# Hyper-V (Windows environments)
# Proxmox (Open source)
```

### Network Configuration
```bash
# Create isolated network segments
# VMware vSphere example:

# Management Network: 192.168.1.0/24
# Internal Corporate Network: 192.168.10.0/24
# DMZ Network: 192.168.100.0/24
# Attack Network: 192.168.200.0/24
```

## Virtual Machine Specifications

### Domain Controller (Windows Server 2022)
```yaml
Hostname: DC01.adlab.local
OS: Windows Server 2022 Standard
CPU: 4 vCPUs
RAM: 8GB
Storage: 60GB
Network: 192.168.1.10/24
Roles:
  - Active Directory Domain Services
  - DNS Server
  - Certificate Services
```

### File Server (Windows Server 2019)
```yaml
Hostname: FS01.adlab.local
OS: Windows Server 2019 Standard
CPU: 2 vCPUs
RAM: 4GB
Storage: 80GB
Network: 192.168.1.15/24
Roles:
  - File and Storage Services
  - Print Services
```

### SQL Server (Windows Server 2019)
```yaml
Hostname: SQL01.adlab.local
OS: Windows Server 2019 Standard
CPU: 4 vCPUs
RAM: 8GB
Storage: 100GB
Network: 192.168.1.25/24
Roles:
  - SQL Server 2019
  - SQL Server Agent
```

### Client Workstations
```yaml
# Workstation 1
Hostname: WS01.adlab.local
OS: Windows 11 Enterprise
CPU: 2 vCPUs
RAM: 4GB
Storage: 40GB
Network: 192.168.10.101/24

# Workstation 2
Hostname: WS02.adlab.local
OS: Windows 10 Enterprise
CPU: 2 vCPUs
RAM: 4GB
Storage: 40GB
Network: 192.168.10.102/24

# Admin Workstation
Hostname: ADMIN01.adlab.local
OS: Windows 11 Enterprise
CPU: 2 vCPUs
RAM: 4GB
Storage: 40GB
Network: 192.168.10.105/24
```

### SIEM Server (Ubuntu 20.04)
```yaml
Hostname: SIEM01.adlab.local
OS: Ubuntu 20.04 LTS
CPU: 6 vCPUs
RAM: 16GB
Storage: 200GB
Network: 192.168.1.30/24
Services:
  - Splunk Enterprise
  - Elasticsearch/Logstash/Kibana
  - Grafana
```

### Attacker Machine (Kali Linux)
```yaml
Hostname: KALI01
OS: Kali Linux 2023.3
CPU: 4 vCPUs
RAM: 8GB
Storage: 60GB
Network: 192.168.200.50/24
Tools: Pre-installed penetration testing tools
```

## Active Directory Setup

### Domain Controller Installation
```powershell
# Install AD DS Role
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools

# Promote to Domain Controller
Install-ADDSForest -DomainName "adlab.local" -SafeModeAdministratorPassword (ConvertTo-SecureString "ComplexP@ssw0rd!" -AsPlainText -Force) -Force

# Restart server
Restart-Computer
```

### DNS Configuration
```powershell
# Configure DNS forwarders
Set-DnsServerForwarder -IPAddress 8.8.8.8, 8.8.4.4

# Create reverse lookup zones
Add-DnsServerPrimaryZone -NetworkID "192.168.1.0/24" -ZoneFile "1.168.192.in-addr.arpa.dns"
Add-DnsServerPrimaryZone -NetworkID "192.168.10.0/24" -ZoneFile "10.168.192.in-addr.arpa.dns"
```

### Certificate Services Setup
```powershell
# Install Certificate Services
Install-WindowsFeature -Name AD-Certificate -IncludeManagementTools

# Configure Enterprise CA
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName "ADLAB-CA" -Force
```

### Organizational Unit Structure
```powershell
# Create OU structure
New-ADOrganizationalUnit -Name "Corporate" -Path "DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Users" -Path "OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Computers" -Path "OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Groups" -Path "OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "ServiceAccounts" -Path "OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Servers" -Path "OU=Corporate,DC=adlab,DC=local"

# Departments
New-ADOrganizationalUnit -Name "IT" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Finance" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "HR" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local"
New-ADOrganizationalUnit -Name "Sales" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local"
```

### User Account Creation
```powershell
# Import user creation script
# Create realistic user accounts with various permissions

$departments = @("IT", "Finance", "HR", "Sales")
$firstNames = @("John", "Jane", "Michael", "Sarah", "David", "Lisa", "Robert", "Emily")
$lastNames = @("Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis")

foreach ($dept in $departments) {
    for ($i = 1; $i -le 20; $i++) {
        $firstName = Get-Random -InputObject $firstNames
        $lastName = Get-Random -InputObject $lastNames
        $username = "$($firstName.ToLower()).$($lastName.ToLower())$i"
        $displayName = "$firstName $lastName"
        
        New-ADUser -Name $displayName -GivenName $firstName -Surname $lastName -SamAccountName $username -UserPrincipalName "$username@adlab.local" -Department $dept -Path "OU=$dept,OU=Users,OU=Corporate,DC=adlab,DC=local" -AccountPassword (ConvertTo-SecureString "Welcome123!" -AsPlainText -Force) -Enabled $true
    }
}

# Create service accounts
$serviceAccounts = @(
    @{Name="SQL_Service"; Description="SQL Server Service Account"},
    @{Name="Web_Service"; Description="Web Application Service Account"},
    @{Name="Backup_Service"; Description="Backup Service Account"},
    @{Name="Monitor_Service"; Description="Monitoring Service Account"}
)

foreach ($account in $serviceAccounts) {
    New-ADUser -Name $account.Name -SamAccountName $account.Name -UserPrincipalName "$($account.Name)@adlab.local" -Description $account.Description -Path "OU=ServiceAccounts,OU=Corporate,DC=adlab,DC=local" -AccountPassword (ConvertTo-SecureString "ServiceP@ssw0rd123!" -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
}

# Set SPNs for service accounts
Set-ADUser -Identity "SQL_Service" -ServicePrincipalNames @{Add="MSSQLSvc/SQL01.adlab.local:1433"}
Set-ADUser -Identity "Web_Service" -ServicePrincipalNames @{Add="HTTP/web01.adlab.local"}
```

### Group Policy Configuration
```powershell
# Import Group Policy module
Import-Module GroupPolicy

# Create security-focused GPOs
New-GPO -Name "Password Policy" -Comment "Enterprise password policy"
New-GPO -Name "Audit Policy" -Comment "Security auditing configuration"
New-GPO -Name "PowerShell Logging" -Comment "PowerShell execution logging"
New-GPO -Name "AppLocker Policy" -Comment "Application whitelisting"

# Link GPOs to domain
New-GPLink -Name "Password Policy" -Target "DC=adlab,DC=local"
New-GPLink -Name "Audit Policy" -Target "DC=adlab,DC=local"
New-GPLink -Name "PowerShell Logging" -Target "DC=adlab,DC=local"

# Configure password policy
Set-GPRegistryValue -Name "Password Policy" -Key "HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" -ValueName "RequireSignOrSeal" -Type DWord -Value 1
```

## Logging and Monitoring Setup

### Windows Event Forwarding
```powershell
# Configure WEC server (on SIEM server or dedicated log collector)
winrm quickconfig -y
wecutil qc

# Configure subscription for AD security events
$subscription = @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
    <SubscriptionId>AD-Security-Events</SubscriptionId>
    <SubscriptionType>SourceInitiated</SubscriptionType>
    <Description>Active Directory Security Events</Description>
    <Enabled>true</Enabled>
    <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
    <ConfigurationMode>Custom</ConfigurationMode>
    <Delivery Mode="Push">
        <Batching>
            <MaxItems>5</MaxItems>
            <MaxLatencyTime>1000</MaxLatencyTime>
        </Batching>
        <PushSettings>
            <Heartbeat Interval="60000"/>
        </PushSettings>
    </Delivery>
    <Query><![CDATA[
        <QueryList>
            <Query Id="0">
                <Select Path="Security">*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4768 or EventID=4769 or EventID=4771 or EventID=4662)]]</Select>
            </Query>
        </QueryList>
    ]]></Query>
    <ReadExistingEvents>false</ReadExistingEvents>
    <TransportName>HTTP</TransportName>
    <ContentFormat>Events</ContentFormat>
    <Locale Language="en-US"/>
    <LogFile>ForwardedEvents</LogFile>
</Subscription>
"@

$subscription | Out-File -FilePath "C:\AD-Security-Subscription.xml" -Encoding UTF8
wecutil cs "C:\AD-Security-Subscription.xml"
```

### Sysmon Installation and Configuration
```powershell
# Download and install Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "C:\Tools\Sysmon.zip"
Expand-Archive -Path "C:\Tools\Sysmon.zip" -DestinationPath "C:\Tools\Sysmon\"

# Download optimized Sysmon configuration
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\Tools\sysmon-config.xml"

# Install Sysmon with configuration
& "C:\Tools\Sysmon\Sysmon64.exe" -accepteula -i "C:\Tools\sysmon-config.xml"

# Verify installation
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational"
```

## SIEM Configuration

### Splunk Installation (Ubuntu)
```bash
# Download Splunk Enterprise
wget -O splunk-9.1.0-1c86ca0bacc3-Linux-x86_64.tgz "https://download.splunk.com/products/splunk/releases/9.1.0/linux/splunk-9.1.0-1c86ca0bacc3-Linux-x86_64.tgz"

# Extract and install
sudo tar xzf splunk-9.1.0-1c86ca0bacc3-Linux-x86_64.tgz -C /opt/
sudo /opt/splunk/bin/splunk start --accept-license

# Set up Splunk to start at boot
sudo /opt/splunk/bin/splunk enable boot-start -user splunk

# Create Splunk user
sudo useradd -r -m -U -d /opt/splunk -s /bin/bash splunk
sudo chown -R splunk:splunk /opt/splunk

# Configure firewall
sudo ufw allow 8000/tcp
sudo ufw allow 8089/tcp
sudo ufw allow 9997/tcp
```

### Splunk Configuration for AD Monitoring
```bash
# Create indexes for different log types
sudo -u splunk /opt/splunk/bin/splunk add index wineventlog -auth admin:changeme
sudo -u splunk /opt/splunk/bin/splunk add index sysmon -auth admin:changeme
sudo -u splunk /opt/splunk/bin/splunk add index powershell -auth admin:changeme
sudo -u splunk /opt/splunk/bin/splunk add index iis -auth admin:changeme

# Install Splunk Universal Forwarder on Windows machines
# Configure inputs.conf for each Windows machine
```

### ELK Stack Installation (Alternative)
```bash
# Install Elasticsearch
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo apt-key add -
echo "deb https://artifacts.elastic.co/packages/8.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt update && sudo apt install elasticsearch

# Install Logstash
sudo apt install logstash

# Install Kibana
sudo apt install kibana

# Install Beats
sudo apt install filebeat winlogbeat

# Configure services
sudo systemctl enable elasticsearch
sudo systemctl enable logstash
sudo systemctl enable kibana
sudo systemctl start elasticsearch
sudo systemctl start logstash
sudo systemctl start kibana
```

## Security Tools Installation

### Windows Tools (on Admin Workstation)
```powershell
# Create tools directory
New-Item -Path "C:\Tools" -ItemType Directory

# Download and install useful tools
$tools = @(
    @{Name="Sysinternals"; URL="https://download.sysinternals.com/files/SysinternalsSuite.zip"},
    @{Name="WiresharkPortable"; URL="https://2.na.dl.wireshark.org/win64/WiresharkPortable64_4.0.8.paf.exe"},
    @{Name="NmapPortable"; URL="https://nmap.org/dist/nmap-7.94-win32.zip"}
)

foreach ($tool in $tools) {
    $output = "C:\Tools\$($tool.Name).zip"
    Invoke-WebRequest -Uri $tool.URL -OutFile $output
    Expand-Archive -Path $output -DestinationPath "C:\Tools\$($tool.Name)\"
}

# Install PowerShell modules for AD management
Install-Module -Name ActiveDirectory -Force
Install-Module -Name GroupPolicy -Force
Install-Module -Name PKI -Force
```

### Kali Linux Tools Update
```bash
# Update Kali Linux
sudo apt update && sudo apt full-upgrade -y

# Install additional tools
sudo apt install -y bloodhound neo4j crackmapexec impacket-scripts

# Install Python tools
pip3 install bloodhound
pip3 install ldap3
pip3 install pyldap

# Configure Neo4j for BloodHound
sudo systemctl enable neo4j
sudo systemctl start neo4j
sudo neo4j-admin set-initial-password 'bloodhound'

# Download additional scripts
git clone https://github.com/PowerShellMafia/PowerSploit.git /opt/PowerSploit
git clone https://github.com/GhostPack/Rubeus.git /opt/Rubeus
git clone https://github.com/BloodHoundAD/BloodHound.git /opt/BloodHound
```

## Network Configuration

### Firewall Rules (pfSense/OPNsense)
```bash
# Allow necessary AD traffic between networks
# DNS: 53/tcp,udp
# Kerberos: 88/tcp,udp
# LDAP: 389/tcp,udp
# LDAPS: 636/tcp,udp
# Global Catalog: 3268/tcp,udp
# Global Catalog SSL: 3269/tcp,udp
# SMB: 445/tcp
# RPC: 135/tcp + dynamic range

# Example iptables rules for Ubuntu router
iptables -A FORWARD -p tcp --dport 53 -j ACCEPT
iptables -A FORWARD -p udp --dport 53 -j ACCEPT
iptables -A FORWARD -p tcp --dport 88 -j ACCEPT
iptables -A FORWARD -p udp --dport 88 -j ACCEPT
iptables -A FORWARD -p tcp --dport 389 -j ACCEPT
iptables -A FORWARD -p tcp --dport 636 -j ACCEPT
iptables -A FORWARD -p tcp --dport 3268 -j ACCEPT
iptables -A FORWARD -p tcp --dport 3269 -j ACCEPT
iptables -A FORWARD -p tcp --dport 445 -j ACCEPT
iptables -A FORWARD -p tcp --dport 135 -j ACCEPT
```

### VLAN Configuration
```bash
# Create VLANs for network segmentation
# VLAN 10: Management (192.168.1.0/24)
# VLAN 20: Corporate (192.168.10.0/24)  
# VLAN 30: DMZ (192.168.100.0/24)
# VLAN 40: Attack (192.168.200.0/24)

# Example switch configuration (Cisco)
vlan 10
 name Management
vlan 20  
 name Corporate
vlan 30
 name DMZ
vlan 40
 name Attack

interface vlan10
 ip address 192.168.1.1 255.255.255.0
interface vlan20
 ip address 192.168.10.1 255.255.255.0
interface vlan30
 ip address 192.168.100.1 255.255.255.0
interface vlan40
 ip address 192.168.200.1 255.255.255.0
```

## Vulnerability Injection

### Intentional Misconfigurations
```powershell
# Create vulnerable service accounts
New-ADUser -Name "VulnService" -SamAccountName "VulnService" -UserPrincipalName "vulnservice@adlab.local" -Path "OU=ServiceAccounts,OU=Corporate,DC=adlab,DC=local" -AccountPassword (ConvertTo-SecureString "Password123!" -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true

# Set weak SPN
Set-ADUser -Identity "VulnService" -ServicePrincipalNames @{Add="HTTP/vulnerable.adlab.local"}

# Create user with pre-auth disabled (for AS-REP roasting)
New-ADUser -Name "NoPreAuth" -SamAccountName "nopreauth" -UserPrincipalName "nopreauth@adlab.local" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local" -AccountPassword (ConvertTo-SecureString "Welcome123!" -AsPlainText -Force) -Enabled $true
Set-ADAccountControl -Identity "nopreauth" -DoesNotRequirePreAuth $true

# Create accounts with weak passwords
$weakPasswords = @("password", "123456", "admin", "Password1")
for ($i = 1; $i -le 4; $i++) {
    New-ADUser -Name "WeakUser$i" -SamAccountName "weakuser$i" -UserPrincipalName "weakuser$i@adlab.local" -Path "OU=Users,OU=Corporate,DC=adlab,DC=local" -AccountPassword (ConvertTo-SecureString $weakPasswords[$i-1] -AsPlainText -Force) -Enabled $true
}

# Add user to privileged group (for testing privilege escalation)
Add-ADGroupMember -Identity "Domain Admins" -Members "weakuser1"
```

### Registry Vulnerabilities
```powershell
# Enable WDigest (credential caching)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 1

# Disable LSA Protection (allows memory dumping)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 0
```

## Testing and Validation

### Connectivity Tests
```powershell
# Test AD connectivity from clients
Test-NetConnection -ComputerName "DC01.adlab.local" -Port 389
Test-NetConnection -ComputerName "DC01.adlab.local" -Port 636
Test-NetConnection -ComputerName "DC01.adlab.local" -Port 88
Test-NetConnection -ComputerName "DC01.adlab.local" -Port 53

# Test DNS resolution
nslookup adlab.local
nslookup DC01.adlab.local
nslookup _ldap._tcp.adlab.local
```

### Domain Join Test
```powershell
# Join client machines to domain
Add-Computer -DomainName "adlab.local" -Credential (Get-Credential) -Restart
```

### Authentication Tests
```powershell
# Test user authentication
$cred = Get-Credential adlab\testuser
Test-ADAuthentication -Credential $cred

# Test service account authentication
$serviceCred = Get-Credential adlab\sql_service
Invoke-Command -ComputerName SQL01 -Credential $serviceCred -ScriptBlock {whoami}
```

### Log Generation Test
```powershell
# Generate test events for monitoring
# Failed authentication
runas /user:adlab\fakeuser cmd

# Successful authentication
runas /user:adlab\testuser cmd

# File access
Get-ChildItem \\DC01\SYSVOL

# Service ticket request
klist get HTTP/web01.adlab.local
```

## Backup and Snapshot Strategy

### VM Snapshots
```bash
# Create baseline snapshots after initial setup
# VMware example:
vmware-vdiskmanager -R /path/to/vm/disk.vmdk

# VirtualBox example:
VBoxManage snapshot "DC01" take "Baseline-Config" --description "Initial AD configuration"
VBoxManage snapshot "SIEM01" take "SIEM-Configured" --description "SIEM tools configured"
```

### AD Database Backup
```powershell
# Backup AD database
wbadmin start backup -backuptarget:E: -include:C:\Windows\NTDS\ -systemstate -quiet

# Export AD configuration
repadmin /showrepl DC01.adlab.local > C:\Backup\AD_Replication_Status.txt
dcdiag /v > C:\Backup\AD_Health_Check.txt
```

## Troubleshooting Common Issues

### DNS Issues
```powershell
# Fix DNS configuration
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses ("192.168.1.10", "8.8.8.8")

# Flush DNS cache
ipconfig /flushdns
Clear-DnsClientCache

# Restart DNS service
Restart-Service DNS
```

### Time Synchronization
```powershell
# Configure NTP on domain controller
w32tm /config /manualpeerlist:"0.pool.ntp.org,1.pool.ntp.org" /syncfromflags:manual
w32tm /config /reliable:yes
Restart-Service w32time

# Sync clients with DC
w32tm /config /syncfromflags:domhier
w32tm /resync
```

### Kerberos Issues
```powershell
# Reset computer account
Reset-ComputerMachinePassword

# Refresh Kerberos tickets
klist purge
gpupdate /force

# Check Kerberos configuration
nltest /dsgetdc:adlab.local
```

## Security Considerations

### Lab Isolation
- Ensure lab environment is completely isolated from production networks
- Use NAT or host-only networking in virtualization platform
- Implement proper firewall rules between lab and external networks
- Regularly update and patch all systems
- Use strong, unique passwords for all accounts

### Data Protection
- Encrypt VM disk files
- Implement backup encryption
- Secure management interfaces
- Use VPN for remote lab access
- Regular security audits of lab infrastructure

### Cleanup Procedures
```powershell
# Reset lab environment script
# Remove all test accounts
Get-ADUser -Filter "Name -like 'Test*'" | Remove-ADUser -Confirm:$false

# Clear event logs
wevtutil cl Security
wevtutil cl System
wevtutil cl Application

# Reset Kerberos tickets
klist purge

# Clear PowerShell history
Remove-Item (Get-PSReadlineOption).HistorySavePath
```

This lab setup provides a comprehensive environment for testing Active Directory security controls, attack techniques, and detection capabilities. Regular maintenance and updates ensure the lab remains effective for security training and research purposes.
