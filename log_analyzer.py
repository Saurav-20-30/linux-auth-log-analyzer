
import subprocess
import re
from datetime import datetime, timedelta


# 1. Collect SSH authentication logs
def get_auth_logs():

    command = [
        "sudo",
        "journalctl",
        "-u", "ssh",
        "--no-pager",
        "-o", "short-iso"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print("Error reading logs:", result.stderr)
        return []

    return result.stdout.splitlines()


# 2. Analyze authentication logs
def analyze_logs(logs):

    successful = 0
    failed = 0
    invalid_users = 0

    usernames = set()
    ip_addresses = set()

    failed_by_ip = {}
    failed_by_user = {}
    failed_timestamps = {}

    for log in logs:

        parts = log.split(maxsplit=1)

        if len(parts) < 2:
            continue

        try:
            timestamp = datetime.fromisoformat(parts[0])
        except ValueError:
            continue

        message = parts[1]

        # Successful login detection
        if "Accepted password" in message:

            successful += 1

            match = re.search(
                r'Accepted password for (\S+) from ([0-9a-fA-F:.]+) port',
                message
            )

            if match:
                username = match.group(1)
                ip = match.group(2)

                usernames.add(username)
                ip_addresses.add(ip)

        # Failed login detection
        elif "Failed password" in message:

            failed += 1

            match = re.search(
                r'Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port',
                message
            )

            if match:

                username = match.group(1)
                ip = match.group(2)

                usernames.add(username)
                ip_addresses.add(ip)

                # Count failures by IP
                failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1

                # Count failures by username
                failed_by_user[username] = failed_by_user.get(username, 0) + 1

                # Store timestamps for time-based detection
                if ip not in failed_timestamps:
                    failed_timestamps[ip] = []

                failed_timestamps[ip].append(timestamp)

        # Invalid username detection
        if "Invalid user" in message:
            invalid_users += 1

    # 3. Detect repeated failures within 60 seconds
    alerts = []
    peak_failures = {}

    for ip, timestamps in failed_timestamps.items():

        timestamps.sort()

        max_count = 0
        left = 0

        for right in range(len(timestamps)):

            while timestamps[right] - timestamps[left] > timedelta(seconds=60):
                left += 1

            current_count = right - left + 1

            if current_count > max_count:
                max_count = current_count

        peak_failures[ip] = max_count

        # 4. Assign severity
        if max_count >= 10:
            severity = "CRITICAL"

        elif max_count >= 5:
            severity = "HIGH"

        elif max_count >= 3:
            severity = "MEDIUM"

        else:
            severity = "LOW"

        if max_count >= 5:

            alerts.append(
                f"[{severity}] Possible brute-force activity from {ip} "
                f"({max_count} failures within 60 seconds)"
            )

    # 5. Generate security report
    report = []

    report.append("========== SSH SECURITY REPORT ==========")
    report.append(f"Generated: {datetime.now()}")
    report.append(f"Total log entries: {len(logs)}")
    report.append(f"Successful logins: {successful}")
    report.append(f"Failed logins: {failed}")
    report.append(f"Invalid user events: {invalid_users}")

    report.append("\nUsernames detected:")

    for username in sorted(usernames):
        report.append(username)

    if not usernames:
        report.append("None")

    report.append("\nSource IP addresses:")

    for ip in sorted(ip_addresses):
        report.append(ip)

    if not ip_addresses:
        report.append("None")

    report.append("\n========== FAILED LOGIN ANALYSIS ==========")

    for ip, count in failed_by_ip.items():

        report.append(
            f"IP: {ip} | Total failures: {count}"
        )

        report.append(
            f"Peak failures within 60 seconds: {peak_failures[ip]}"
        )

    report.append("\n========== USERNAME ANALYSIS ==========")

    for username, count in failed_by_user.items():

        report.append(
            f"Username: {username} | Failed events: {count}"
        )

    report.append("\n========== SECURITY ALERTS ==========")

    if alerts:

        for alert in alerts:
            report.append(alert)

    else:
        report.append("No brute-force pattern detected.")

    report.append("\n========== END OF REPORT ==========")

    # Display report
    final_report = "\n".join(report)

    print(final_report)

    # Save report
    with open("report.txt", "w") as file:
        file.write(final_report)

    print("\nReport saved successfully as report.txt")


# 6. Main program
logs = get_auth_logs()
analyze_logs(logs)
