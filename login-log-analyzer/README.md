# Login Log Analyzer

A lightweight Python tool that parses authentication logs, summarizes successful and failed login activity, and flags IP addresses with repeated failed login attempts.

This project is intended for learning Python automation and basic defensive security monitoring.

## Features

- Parses timestamp, username, IP address, and login status.
- Counts successful and failed login attempts.
- Summarizes failed attempts by username and IP address.
- Flags IP addresses that reach a configurable failed-attempt threshold.
- Assigns a basic severity label to flagged IP addresses.
- Exports reports in TXT, JSON, and CSV formats.
- Skips malformed or unsupported log lines and reports how many were skipped.
- Uses only Python's standard library; no third-party packages are required.

## Project structure

```text
login-log-analyzer/
├── login_log_analyzer.py
├── README.md
├── .gitignore
├── log/
│   └── log.txt
├── reports/
│   └── .gitkeep
└── tests/
    └── test_login_log_analyzer.py
```

## Requirements

- Python 3.9 or newer
- No external dependencies

## Quick start

1. Clone the repository:

   ```bash
   git clone https://github.com/YOUR-USERNAME/login-log-analyzer.git
   cd login-log-analyzer
   ```

2. Add your log entries to `log/log.txt` using the supported format below.

3. Run the analyzer:

   ```bash
   python login_log_analyzer.py
   ```

4. Find the generated reports in the `reports/` directory:
   - `result_log.txt`
   - `report.json`
   - `report.csv`

## Supported log format

Each supported line must contain a timestamp, a username, an IP address, and one of the recognized status phrases:

```text
2026-12-04 10:30:00 user=mustafa ip=192.168.1.10 Successful login
2026-12-04 10:31:12 user=admin ip=203.0.113.25 Failed login
```

The timestamp format is `YYYY-MM-DD HH:MM:SS` (a `T` separator is also accepted). IPv4 and IPv6 addresses are validated.

`log/log.txt` includes synthetic sample data. Replace it with your own authorized test logs when experimenting.

## Configuration

You can customize the input file, report directory, and suspicious-IP threshold:

```bash
python login_log_analyzer.py --input log/log.txt --output reports --threshold 5
```

- `--input`: path to the log file.
- `--output`: directory where reports are saved.
- `--threshold`: minimum number of failed attempts from one IP before it is flagged. Default: `3`.

## Example output

```text
Log analysis completed successfully.
Records analyzed: 8
Suspicious IPs found: 1
Reports saved to: .../reports
```

The exact numbers depend on the contents of your input file.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Detection notes and limitations

- The current detection rule is a simple count-based threshold. It is not a complete brute-force detection system.
- Events are counted across the entire input file; time-window correlation is not implemented yet.
- Severity is a basic heuristic based on the configured threshold, not a risk score.
- The tool analyzes only the log format documented above. Real systems may use different formats and fields.
- A flagged IP is an indicator for investigation, not proof of malicious activity.

## Responsible use

Use this tool only with logs you own or are explicitly authorized to analyze. The sample log entries are synthetic and use documentation-only IP ranges.

## Future improvements

- Detect bursts of failed logins within a configurable time window.
- Add more log format parsers.
- Add richer unit and integration tests.
- Support configurable detection rules and structured logging.

## License

Choose a license before making the repository public (for example, MIT). If you add a license, include the appropriate `LICENSE` file.
