import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_FILE = BASE_DIR / "log" / "log.txt"
DEFAULT_REPORT_DIR = BASE_DIR / "reports"

# Example:
# 2026-12-04 10:30:00 user=mustafa ip=192.168.1.10 Successful login
LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+"
    r"user=(?P<username>[A-Za-z0-9_.-]+).*?"
    r"\bip=(?P<ip>\S+)",
    re.IGNORECASE,
)


def parse_log_line(line):
    """Parse one log line. Return a record, or None if it is invalid."""
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    status_text = line.lower()
    if "successful login" in status_text:
        state = "Successful"
    elif "failed login" in status_text:
        state = "Failed"
    else:
        return None

    try:
        timestamp = datetime.strptime(
            match.group("timestamp").replace("T", " "),
            "%Y-%m-%d %H:%M:%S",
        )
        address = str(ip_address(match.group("ip")))
    except ValueError:
        return None

    return {
        "timestamp": timestamp.isoformat(sep=" "),
        "username": match.group("username"),
        "ip": address,
        "state": state,
    }


def analyze_logs(log_file, report_dir, threshold=3):
    """Analyze login events and write TXT, JSON, and CSV reports."""
    if threshold < 1:
        raise ValueError("The suspicious-attempt threshold must be at least 1.")

    if not log_file.is_file():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    report_dir.mkdir(parents=True, exist_ok=True)

    records = []
    failed_users = Counter()
    failed_ips = Counter()
    successful_login = 0
    failed_login = 0
    invalid_lines = 0
    failed_by_ip_users = defaultdict(set)

    with log_file.open("r", encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue

            record = parse_log_line(line)
            if record is None:
                invalid_lines += 1
                continue

            records.append(record)

            if record["state"] == "Successful":
                successful_login += 1
            else:
                failed_login += 1
                failed_users[record["username"]] += 1
                failed_ips[record["ip"]] += 1
                failed_by_ip_users[record["ip"]].add(record["username"])

    sorted_ips = sorted(
        failed_ips.items(),
        key=lambda item: (-item[1], item[0]),
    )

    suspicious_ips = [
        {
            "ip": ip,
            "failed_attempts": count,
            "severity": "High" if count >= threshold * 2 else "Medium",
            "targeted_users": sorted(failed_by_ip_users[ip]),
        }
        for ip, count in sorted_ips
        if count >= threshold
    ]

    report_data = {
        "summary": {
            "total_records": len(records),
            "total_successful_logins": successful_login,
            "total_failed_logins": failed_login,
            "invalid_lines_skipped": invalid_lines,
            "suspicious_ip_threshold": threshold,
        },
        "login_records": records,
        "failed_users": dict(failed_users),
        "failed_ips": dict(failed_ips),
        "suspicious_ips": suspicious_ips,
    }

    txt_path = report_dir / "result_log.txt"
    json_path = report_dir / "report.json"
    csv_path = report_dir / "report.csv"

    with txt_path.open("w", encoding="utf-8") as output:
        output.write("LOGIN LOG ANALYSIS REPORT\n")
        output.write("=" * 28 + "\n\n")
        output.write(f"Total records: {len(records)}\n")
        output.write(f"Successful logins: {successful_login}\n")
        output.write(f"Failed logins: {failed_login}\n")
        output.write(f"Invalid lines skipped: {invalid_lines}\n\n")

        output.write("LOGIN RECORDS\n")
        output.write("-" * 13 + "\n")
        for record in records:
            output.write(
                f"{record['timestamp']} | {record['username']} | "
                f"{record['ip']} | {record['state']}\n"
            )

        output.write("\nFAILED LOGINS BY USER\n")
        output.write("-" * 21 + "\n")
        for username, count in failed_users.most_common():
            output.write(f"{username}: {count}\n")

        output.write("\nFAILED LOGINS BY IP\n")
        output.write("-" * 19 + "\n")
        for ip, count in sorted_ips:
            output.write(f"{ip}: {count}\n")

        output.write(f"\nSUSPICIOUS IPs ({threshold}+ failed attempts)\n")
        output.write("-" * 40 + "\n")
        if suspicious_ips:
            for item in suspicious_ips:
                output.write(
                    f"{item['ip']} | Attempts: {item['failed_attempts']} | "
                    f"Severity: {item['severity']} | "
                    f"Targeted users: {', '.join(item['targeted_users'])}\n"
                )
        else:
            output.write("No suspicious IPs detected.\n")

    with json_path.open("w", encoding="utf-8") as output:
        json.dump(report_data, output, indent=4)

    with csv_path.open("w", newline="", encoding="utf-8") as output:
        fieldnames = ["timestamp", "username", "ip", "state"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    return report_data


def main():
    parser = argparse.ArgumentParser(
        description="Analyze login logs and identify suspicious IP addresses."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_LOG_FILE,
        help=f"Input log file (default: {DEFAULT_LOG_FILE})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_DIR,
        help=f"Output report directory (default: {DEFAULT_REPORT_DIR})",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Minimum failed attempts from an IP to flag it (default: 3).",
    )
    args = parser.parse_args()

    try:
        report = analyze_logs(args.input, args.output, args.threshold)
    except (FileNotFoundError, PermissionError, ValueError) as error:
        parser.error(str(error))

    summary = report["summary"]
    print("Log analysis completed successfully.")
    print(f"Records analyzed: {summary['total_records']}")
    print(f"Suspicious IPs found: {len(report['suspicious_ips'])}")
    print(f"Reports saved to: {args.output.resolve()}")


if __name__ == "__main__":
    main()
