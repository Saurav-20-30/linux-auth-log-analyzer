# Linux Authentication Log Analyzer

A beginner-friendly Python cybersecurity project that analyzes Linux SSH authentication logs and identifies suspicious login activity.

## Features

- Collects SSH authentication logs using `journalctl`.
- Detects successful and failed login events.
- Identifies invalid username events.
- Extracts usernames and source IP addresses.
- Counts failed login events by IP address and username.
- Detects repeated login failures within 60 seconds.
- Assigns severity levels: LOW, MEDIUM, HIGH, and CRITICAL.
- Generates a security report.

## Technologies Used

- Python 3
- Linux (Kali Linux)
- Regular Expressions
- Linux journalctl

## Requirements

- Kali Linux or another system using systemd.
- Python 3
- OpenSSH server

## How to Run

Clone the repository:

```bash
git clone https://github.com/Saurav-20-30/linux-auth-log-analyzer.git
```

Navigate into the project:

```bash
cd linux-auth-log-analyzer
```

Run the analyzer:

```bash
python3 log_analyzer.py
```

The program may ask for your sudo password to access SSH authentication logs.

## Screenshots

### Program Output
![Program Output](Screenshots/Program.png)

### Generated Security Report
![Security Report](Screenshots/Report.png)

## Project Purpose

This project was created to understand Linux authentication logs, basic security monitoring, and the detection of suspicious SSH login activity.

## Author

**Saurav Patil**

GitHub: https://github.com/Saurav-20-30
