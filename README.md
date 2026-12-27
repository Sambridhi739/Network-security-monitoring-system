# Automated Network Security Monitoring and Incident Response System

## Project Overview

A SOC-style network security monitoring prototype developed
using Python, Kali Linux, Flask, SQLite and Cisco IOS
configuration analysis.

The system collects network activity through an HTTP
honeypot, detects suspicious activity patterns, correlates
related security alerts, and generates incident
investigation reports.

## Key Features

- HTTP honeypot and network event logging
- Automated threat detection
- Simulated authentication failure detection
- Real-time security monitoring dashboard
- Source IP investigation and filtering
- Alert severity classification
- Incident investigation status management
- Automatic alert correlation
- Automated Markdown and PDF incident reporting
- Cisco IOS configuration security auditing
- Dashboard login authentication
- Secure password hashing and CSRF protection
- Automated system startup and shutdown

## Technologies Used

| Technology | Purpose |
|---|---|
| Kali Linux | Security testing environment |
| Oracle VirtualBox | Virtual network laboratory |
| Python | Backend and detection engine |
| Flask | Security monitoring dashboard |
| SQLite | Security event storage |
| Chart.js | Traffic and severity visualization |
| ReportLab | PDF report generation |
| Flask-Login | Authentication and sessions |
| Flask-WTF | CSRF protection |
| Cisco IOS | Configuration security analysis |
| Bash | System automation |
| Git and GitHub | Version control |

## System Architecture

```mermaid
flowchart TD
    A[Windows Test Client] --> B[HTTP Honeypot]
    B --> C[JSON Event Logs]
    B --> E[(SQLite Database)]
    C --> D[Detection Engine]
    D --> E
    E --> F[Automatic Correlation Engine]
    F --> E
    E --> G[Flask SOC Dashboard]
    E --> H[Incident Report Generator]
    H --> I[PDF Reports]
    I --> G
    J[Cisco IOS Configuration] --> K[Cisco Security Auditor]
    K --> L[JSON Audit Results]
    L --> G
```

## Network Laboratory

| Component | Configuration |
|---|---|
| Host operating system | Windows |
| Guest operating system | Kali Linux |
| Virtualization | Oracle VirtualBox |
| Internet connectivity | NAT |
| Testing network | Host-only adapter |
| Windows host IP | 192.168.56.1 |
| Kali lab IP | 192.168.56.101 |
| Honeypot port | 8080 |
| Dashboard port | 5000 |

## Threat Detection Rules

| Detection | Threshold | Severity |
|---|---|---|
| High HTTP Request Rate | 10 requests within 30 seconds | MEDIUM |
| Sensitive Path Probing | 3 matching requests within 30 seconds | MEDIUM |
| Authentication Failure Pattern | 5 failures within 60 seconds | HIGH |

These rules identify potentially suspicious activity.
They do not independently establish that an attack occurred.

## Alert Correlation

The correlation engine groups related alerts from the same
source IP within a 10-minute session.

At least two distinct detection types are required to
create a correlated investigation case.

The automatic correlation engine checks for related
alerts every 30 seconds.

## Cisco Configuration Security Auditing

The offline Cisco IOS auditor checks for:

- Telnet remote management
- Unencrypted HTTP management
- Default SNMP community strings
- Missing explicit SSH version 2 configuration
- Missing explicit login protection

The auditor provides severity classifications and
remediation recommendations.

## Security Features

- Username and password authentication
- Password hashing using Werkzeug
- Flask-Login session management
- CSRF protection using Flask-WTF
- Parameterized SQL queries
- Local dashboard access
- Protected incident report downloads
- Exclusion of private logs and credentials from Git

## Verified Laboratory Results

| Metric | Recorded Result |
|---|---:|
| HTTP requests | 116 |
| Security alerts | 8 |
| HIGH severity alerts | 3 |
| MEDIUM severity alerts | 5 |
| Correlated investigation cases | 1 |
| Cisco configuration findings | 5 |
| SQLite integrity check | Passed |

These figures represent a recorded controlled laboratory
test, not real-world attack statistics.

## Installation

Clone the repository:

```bash
git clone https://github.com/Sambridhi739/network-security-monitoring-system.git
cd network-security-monitoring-system
```

Create the Python virtual environment:

```bash
cd honeypot
python3 -m venv venv
source venv/bin/activate
pip install -r ../requirements.txt
```

Initialize the database and correlation table:

```bash
python database.py
python correlator.py
```

Create a dashboard administrator:

```bash
python create_admin.py
```

Configure the VirtualBox host-only network and update
the honeypot HOST address if required.

## Running the System

```bash
chmod +x start_system.sh stop_system.sh
./start_system.sh
```

Open the dashboard inside Kali:

http://127.0.0.1:5000

Stop the system:

```bash
./stop_system.sh
```

## Monitoring Runtime Logs

```bash
tail -f runtime_logs/honeypot.log
tail -f runtime_logs/detector.log
tail -f runtime_logs/dashboard.log
tail -f runtime_logs/correlator.log
```

## Running the Cisco Auditor

```bash
cd ../cisco-audit
python3 cisco_auditor.py sample_router.cfg
```

The generated audit results are displayed in the
Flask dashboard.

## Limitations and Future Scope

- Rule-based detection rather than machine learning
- Simulated HTTP authentication service
- Limited Cisco IOS configuration checks
- No production HTTPS deployment
- No automatic process crash recovery
- No role-based access control
- No login rate limiting
- Improved traffic time-series visualization
- Future IDS and firewall log integration

## Ethical Use

This project was developed for educational purposes
and authorized security testing in an isolated
virtual laboratory.

It is a security monitoring prototype, not a
production-grade SIEM or a complete intrusion
detection platform.

## Author

Sambridhi

GitHub: https://github.com/Sambridhi739

## Project Screenshots

### Secure SOC Analyst Login

![Login](docs/screenshots/login.png)

### Network Security Monitoring Dashboard

![Dashboard](docs/screenshots/dashboard.png)

### HTTP Traffic Analysis

![Traffic](docs/screenshots/traffic.png)

### Alert Severity Distribution

![Severity](docs/screenshots/severity.png)

### Correlated Investigation Cases

![Correlation](docs/screenshots/correlation.png)

### Cisco Configuration Security Audit

![Cisco Audit](docs/screenshots/cisco-audit.png)

### Automated Incident Report

![Incident Report](docs/screenshots/incident-report.png)

