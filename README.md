# Log File Security Analyzer

A Python security monitoring utility developed as part of the **VirtualWorks Cyber Security Internship** (`task4`). This script parses server and authentication logs to detect brute-force login patterns, isolate suspicious IP addresses, and highlight high-severity security alerts.

## Features
- **Brute-Force Detection:** Tracks failed login counts per IP address and flags sources exceeding the threshold (default: 3 attempts).
- **Critical Alert Extraction:** Automatically isolates `ERROR`, `CRITICAL`, `UNAUTHORIZED`, and `MALWARE` events for rapid triage.
- **Built-in Demo Mode:** Includes sample security log entries so the script can be tested immediately without an external `.log` file, while also supporting custom file paths.
- **Zero External Dependencies:** Uses only Python's standard `re` and `collections` modules.

## Prerequisites
- Python 3.x

## How to Run
1. Clone the repository:
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/virtualworks-log-file-analyzer.git
   cd virtualworks-log-file-analyzer
