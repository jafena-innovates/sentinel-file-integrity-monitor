# SENTINEL – File Integrity Monitor

A Python-based cybersecurity application that monitors files and detects unauthorized changes using SHA-256 cryptographic hashing.

## Features

- **SHA-256 Hashing:** Generates unique file hashes to verify file integrity.
- **Baseline Creation:** Records trusted file states.
- **Tamper Detection:** Detects modified, deleted and newly added files.
- **Real-Time Monitoring:** Uses Watchdog to monitor filesystem events.
- **Security Dashboard:** Graphical interface built using Tkinter.
- **Security Reports:** Generates timestamped JSON scan reports.
- **Scan History:** Maintains a record of previous scan results.

## Technologies Used

- Python
- Tkinter
- SHA-256
- Watchdog
- JSON
- Git and GitHub

## Project Structure

```text
File-Integrity-Monitor/
├── main.py
├── dashboard.py
├── baseline.json
├── history.json
├── README.md
├── monitored_files/
└── reports/
```

## Installation

1. Install Python 3.
2. Clone or download this repository.
3. Install the required dependency:

```bash
python -m pip install watchdog
```

## How to Run

Launch the graphical dashboard:

```bash
python dashboard.py
```

Create a trusted baseline before monitoring files.

Use the dashboard to start monitoring, scan files and view reports.

## How It Works

SENTINEL calculates SHA-256 hashes of monitored files and compares them with previously recorded baseline hashes.

When file changes are detected, the application identifies modified, deleted and newly added files and records scan results.

## Project Purpose

This project demonstrates practical concepts in file integrity monitoring, cryptographic hashing, filesystem event detection and basic cybersecurity automation.

## Security Limitation

The baseline and reports are stored locally. An attacker with access to the project files may alter them. Production deployment would require protected or remotely stored baselines and additional security controls.

---

Developed as a cybersecurity portfolio project.