# IPIntel: Advanced IP Intelligence CLI Tool

## Overview

IPIntel is a cross-platform command-line tool for gathering detailed, publicly available information about IP addresses. It provides geolocation, ISP, reverse DNS, blacklist status, WHOIS, BGP info, and more. It also includes advanced ("grey area") features such as passive device fingerprinting, limited port scanning, and Bluetooth beacon discovery.

## Features

- Geolocation (city, region, country)
- ISP and organization info
- Hostname via reverse DNS lookup
- Blacklist/reputation status (Spamhaus DNSBL)
- WHOIS registration data (IP and domain)
- Passive DNS history (stub, CIRCL registration required)
- BGP and routing info (ASN, network blocks)
- Ping feature to check reachability
- Passive device fingerprinting (SYN scan, OS guess)
- Limited port scanning (SYN scan, random order)
- Bluetooth beacon discovery (Linux/macOS only)
- Rich, colored CLI output and JSON export
- Warnings and opt-in for "grey area" features

## Installation

1. Clone the repository:
   ```bash
   git clone <your-repo-url>
   cd <your-repo>
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   # For Bluetooth features:
   pip install pybluez
   # For port scanning/fingerprinting:
   pip install scapy
   ```

## Usage

Run the CLI:
```bash
python cli.py [COMMAND] [OPTIONS]
```

### Examples

- Basic info:
  ```bash
  python cli.py info 8.8.8.8
  ```
- JSON output:
  ```bash
  python cli.py info 8.8.8.8 --json
  ```
- Passive fingerprinting (grey area):
  ```bash
  python cli.py fingerprint 8.8.8.8
  ```
- Port scan (grey area):
  ```bash
  python cli.py portscan 8.8.8.8 --ports 22,80,443
  ```
- Bluetooth beacon discovery (grey area):
  ```bash
  python cli.py bluetooth
  ```

## Ethical & Legal Notice

- Some features (fingerprinting, port scanning, Bluetooth) may be considered intrusive or unethical in some contexts. Use only with explicit permission.
- The tool prints clear warnings before running any "grey area" feature.
- Respect all applicable laws and terms of service.

## Cross-Platform Notes

- Tested on macOS and Linux. Windows support is present for most features, but Bluetooth may not work.
- Uses only cross-platform libraries where possible.

## Packaging

- To install as a CLI tool, add an entry point in `setup.py` or `pyproject.toml` (not included by default).

## Data Sources

- Geolocation: [ip-api.com](http://ip-api.com)
- Blacklist: Spamhaus DNSBL
- WHOIS: python-whois, ipwhois
- BGP: ipwhois
- Passive DNS: CIRCL (stub)

## Troubleshooting

- Some features require root/admin privileges (e.g., SYN scans, Bluetooth).
- Ensure all dependencies are installed (`pip install -r requirements.txt`).
- For Bluetooth, use Linux/macOS and ensure your user has access to Bluetooth hardware.

## License

MIT License
