import re
from collections import Counter

SAMPLE_LOGS = """
2026-11-27 10:12:01 INFO User admin logged in successfully from 192.168.1.10
2026-11-27 10:14:22 WARNING Failed login attempt for user root from 45.33.32.156
2026-11-27 10:14:25 WARNING Failed login attempt for user root from 45.33.32.156
2026-11-27 10:14:29 WARNING Failed login attempt for user admin from 45.33.32.156
2026-11-27 10:14:33 WARNING Failed login attempt for user test from 45.33.32.156
2026-11-27 10:15:10 ERROR Unauthorized access attempt blocked from 103.21.244.0
2026-11-27 10:18:45 WARNING Failed login attempt for user guest from 192.168.1.25
2026-11-27 10:20:00 CRITICAL Malware signature detected in upload from 185.220.101.4
"""

BRUTE_FORCE_THRESHOLD = 3


def analyze_logs(log_lines):
    failed_ips = Counter()
    critical_events = []
    total_lines = 0

    for line in log_lines:
        line = line.strip()
        if not line:
            continue
        total_lines += 1

        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        ip = ip_match.group(0) if ip_match else "Unknown IP"

        if "failed login" in line.lower() or "authentication failure" in line.lower():
            failed_ips[ip] += 1

        if any(tag in line.upper() for tag in ["ERROR", "CRITICAL", "UNAUTHORIZED", "MALWARE"]):
            critical_events.append(line)

    brute_force_suspects = {
        ip: count for ip, count in failed_ips.items() if count >= BRUTE_FORCE_THRESHOLD
    }

    return total_lines, failed_ips, brute_force_suspects, critical_events


def main():
    print("=== Log File Security Analyzer ===")
    file_path = input("Enter path to log file (or press Enter to run with built-in sample logs): ").strip()

    if file_path:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                log_lines = f.readlines()
        except FileNotFoundError:
            print(f"Error: File '{file_path}' not found.")
            return
        except Exception as err:
            print(f"Error reading file: {err}")
            return
    else:
        print("Using built-in sample security logs...")
        log_lines = SAMPLE_LOGS.strip().splitlines()

    total_lines, failed_ips, suspects, critical_events = analyze_logs(log_lines)

    print(f"\n--- Security Analysis Summary ({total_lines} log entries scanned) ---")

    print("\n1. Failed Login Attempts by IP:")
    if failed_ips:
        for ip, count in failed_ips.most_common():
            print(f"   - {ip}: {count} attempt(s)")
    else:
        print("   - None detected.")

    print(f"\n2. Potential Brute-Force IPs (>= {BRUTE_FORCE_THRESHOLD} failures):")
    if suspects:
        for ip, count in suspects.items():
            print(f"   [ALERT] {ip} flagged with {count} failed login attempts!")
    else:
        print("   - No brute-force activity detected.")

    print("\n3. High-Severity / Critical Events:")
    if critical_events:
        for event in critical_events:
            print(f"   - {event}")
    else:
        print("   - No critical events detected.")


if __name__ == "__main__":
    main()
