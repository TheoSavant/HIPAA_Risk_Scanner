# HIPAA Compliance Risk Scanner (Trinity-Ready)

## Overview
Automated HIPAA compliance scanner evaluating:

- **Network ports & services** (via Nmap)
- **SSH configuration** (detects weak settings)
- **HTTPS headers** (HSTS, CSP)
- **Installed software CVEs** (auto-scoring via NVD)
- **Risk scoring** with Excel and HTML dashboards

This project is designed to showcase practical cybersecurity and HIPAA risk assessment skills.

## Features
- **Port Scan**: Detect open ports and assign HIPAA severity
- **SSH Check**: Flags weak configs
- **HTTPS Security Check**: Detects missing HSTS/CSP headers
- **CVE Auto-Scoring**: Queries NVD for known vulnerabilities
- **Reporting**: Generates Excel and HTML dashboards
- **Risk Score**: Each finding gets a 1–10 risk score, overall compliance rating

## Usage
```bash
pip install -r requirements.txt
python scanner.py
