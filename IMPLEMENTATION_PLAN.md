# IP Intelligence CLI Tool Implementation Plan

## 1. Project Setup
- Initialize Python project
- Use `typer` for CLI parsing
- Add `requirements.txt` with dependencies
- Set up Git for version control

## 2. Core Features & Libraries

### a. Input & Validation
- Use `typer` for CLI
- Validate IPs with `ipaddress`

### b. Geolocation, ISP, Organization
- Use `ip-api.com` (free, no API key)

### c. Reverse DNS Lookup
- Use `socket.gethostbyaddr()`

### d. Blacklist & Reputation
- Optionally: Check public DNSBLs (Spamhaus, etc.) via DNS queries (no API key)

### e. WHOIS Registration Data
- Use `python-whois` for domain WHOIS
- Use `ipwhois` for IP WHOIS and BGP info

### f. Passive DNS History
- Use CIRCL Passive DNS (registration required, but no API key)

### g. BGP & Routing Info
- Use `ipwhois` for ASN, network block

### h. Ping Feature
- Use `subprocess` to call system `ping`
- Parse output for reachability/latency

## 3. Grey Area Features

### a. Passive Device Fingerprinting
- Use `scapy` for SYN packets, analyze TTL, window size, TCP options
- Optionally: integrate with `nmap`

### b. Limited Port Scanning
- Use `scapy` or `python-nmap` for common ports
- Rate-limit and randomize scan order

### c. Bluetooth Beacon Spoofing
- Use `pybluez` or `bluepy` (Linux/macOS only)
- Warn user, require explicit opt-in

## 4. Output Formatting
- Use `rich` for colored/tabular output
- Add `--json` flag for machine-readable output
- Print clear warnings for “grey area” features

## 5. Error Handling & API Rate Limits
- Use try/except for all network/API calls
- Respect API rate limits (where applicable)
- Cache results locally (optional)

## 6. Cross-Platform Compatibility
- Test on macOS, Linux, Windows
- Use cross-platform libraries
- Warn if OS-specific features unsupported

## 7. Packaging & Distribution
- Add CLI entry point in `setup.py` or `pyproject.toml`
- Document install/usage in `README.md`

## 8. Documentation & Ethics
- Document features, data sources, privacy
- Warn and require opt-in for scanning/fingerprinting/spoofing
- Provide example usage and troubleshooting tips
