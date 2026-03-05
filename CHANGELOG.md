# Changelog

All notable changes to LogReaper will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-01-27

### Added

- Initial release of LogReaper
- High-speed log parsing engine in C11
- 8 analysis modules: auth, network, system, application, web, kernel, mail, database
- 25+ log source support (syslog, auth.log, kern.log, Apache, Nginx, MySQL, PostgreSQL, etc.)
- Threat detection with categorized patterns:
  - Authentication attacks (brute force, privilege escalation, sudo abuse)
  - Network threats (port scanning, DDoS indicators, DNS tunneling)
  - Web attacks (SQL injection, XSS, path traversal, webshell detection)
  - System compromise (rootkit indicators, cron manipulation, binary replacement)
  - Malware indicators (reverse shells, crypto miners, C2 beacons)
- IOC extraction (IPs, domains, hashes, URLs, email addresses)
- Timeline reconstruction with chronological event ordering
- Live monitoring mode (`-f` flag) with real-time alerting
- Multiple output formats: terminal (colored), JSON (`-j`), CSV (`-c`)
- Severity classification: CRITICAL, HIGH, MEDIUM, LOW, INFO
- Summary statistics with threat breakdown
- Recursive directory scanning
- Verbose mode for detailed analysis output
- Makefile with `install`, `clean`, and `uninstall` targets
- Static build support (`make STATIC=1`)
- Debug build support (`make DEBUG=1`)

### Security

- Safe string handling with bounded operations
- Input validation on all file paths
- Signal handling for clean shutdown during live monitoring

[1.0.0]: https://github.com/bad-antics/nullsec-logreaper/releases/tag/v1.0.0
