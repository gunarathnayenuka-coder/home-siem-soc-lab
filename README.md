# Home SIEM & SOC Analyst Detection Lab

A lightweight, zero-dependency Python **Home SIEM & SOC Analyst Detection Lab** that ingests Linux `auth.log`, `sudo` audit trails, and HTTP web server logs, correlates attacks using **MITRE ATT&CK**-mapped detection rules, stores telemetry in **SQLite**, and serves a real-time **SOC Analyst Web Console**.

## Features
- **Real-Time Log Ingestion & Parsing**: Parses SSH failed/accepted logins, `sudo` command executions, and HTTP access logs.
- **MITRE ATT&CK Detection Rules (`rules/detection_rules.json`)**:
  - `SIEM-001` (`T1110.001`) — SSH Brute-Force Attack (>10 failed logins in 120s)
  - `SIEM-002` (`T1078`) — Successful Login Following Brute-Force Attack
  - `SIEM-003` (`T1548.003`) — Suspicious Privilege Escalation / Remote Script Fetch via `sudo`
  - `SIEM-004` (`T1190`) — Web Application SQL Injection & Path Traversal Probes
- **Interactive SOC Web Console**: Live KPI metrics, failed-login spike visualization, one-click attack simulation (`203.0.113.7`), alert triage/resolution, and IP containment.
- **100% Standard Library Python**: Runs anywhere with Python 3.10+ (zero third-party pip packages required).

## Quick Start
```bash
python siem_engine.py
# Open http://127.0.0.1:8081 and click "Simulate Brute-Force & Web Attack"
```

## Run Automated Tests
```bash
python -m unittest test_siem.py -v
```

## Author
**Yenuka Gunarathna** (`@gunarathnayenuka-coder`) — Cybersecurity Engineer | Web & API Security | SOC & DFIR
