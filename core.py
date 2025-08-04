import ipaddress
import socket
import subprocess
import requests
import sys

def validate_ip(ip: str) -> str:
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        raise ValueError(f"Invalid IP address: {ip}")

def geolocate_ip(ip: str):
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,query"
    try:
        resp = requests.get(url, timeout=5)
        data = resp.json()
        if data.get("status") == "success":
            # Add Google Maps link
            data["maps_link"] = f"https://maps.google.com/?q={data.get('lat')},{data.get('lon')}"
            return data
        else:
            return {"error": data.get("message", "Unknown error")}
    except Exception as e:
        return {"error": str(e)}

def reverse_dns(ip: str):
    try:
        host, aliases, addrs = socket.gethostbyaddr(ip)
        return {"hostname": host, "aliases": aliases, "addresses": addrs}
    except Exception as e:
        return {"error": str(e)}

def ping_ip(ip: str):
    try:
        count = "-c" if sys.platform != "win32" else "-n"
        result = subprocess.run([
            "ping", count, "4", ip
        ], capture_output=True, text=True, timeout=10)
        output = result.stdout
        # Parse average latency if possible
        avg_latency = None
        if "avg" in output or "/" in output:
            import re
            match = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", output)
            if match:
                avg_latency = match.group(2) + " ms"
        return {"output": output, "avg_latency": avg_latency}
    except Exception as e:
        return {"error": str(e)}

def check_dnsbl(ip: str):
    import dns.resolver
    reversed_ip = '.'.join(reversed(ip.split('.')))
    lists = {
        "Spamhaus": f"{reversed_ip}.zen.spamhaus.org",
        "Barracuda": f"{reversed_ip}.b.barracudacentral.org",
        "SORBS": f"{reversed_ip}.dnsbl.sorbs.net",
        "Spamcop": f"{reversed_ip}.bl.spamcop.net",
    }
    results = {}
    for name, query in lists.items():
        try:
            dns.resolver.resolve(query, 'A')
            results[name] = True
        except dns.resolver.NXDOMAIN:
            results[name] = False
        except Exception:
            results[name] = None
    return results

def whois_ip(ip: str):
    from ipwhois import IPWhois
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=2)
        # Extract key fields
        return {
            "asn": res.get("asn"),
            "asn_description": res.get("asn_description"),
            "network": res.get("network", {}),
            "entities": res.get("entities"),
            "objects": res.get("objects"),
            "raw": res
        }
    except Exception as e:
        return {"error": str(e)}

def whois_domain(domain: str):
    import whois
    try:
        w = whois.whois(domain)
        return {
            "domain_name": w.domain_name,
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "emails": w.emails,
            "name_servers": w.name_servers,
            "raw": str(w)
        }
    except Exception as e:
        return {"error": str(e)}

def passive_dns_history(ip: str):
    # CIRCL Passive DNS requires registration, stub for now
    return {
        "info": "CIRCL Passive DNS lookup requires registration.",
        "url": "https://www.circl.lu/services/passive-dns/",
        "suggestion": "Register for an API key and implement lookup for full results."
    }

def bgp_info(ip: str):
    from ipwhois import IPWhois
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=1)
        return {
            "asn": res.get('asn', None),
            "asn_description": res.get('asn_description', None),
            "network": res.get('network', {}),
            "cidr": res.get('network', {}).get('cidr'),
            "name": res.get('network', {}).get('name'),
            "type": res.get('network', {}).get('type'),
        }
    except Exception as e:
        return {"error": str(e)}

def passive_fingerprint(ip: str):
    from scapy.all import IP, TCP, sr1, conf
    conf.verb = 0
    try:
        pkt = IP(dst=ip)/TCP(dport=80, flags='S')
        resp = sr1(pkt, timeout=2)
        if resp is None:
            return {"error": "No response to SYN packet. Host may be down or filtered."}
        result = {
            "ttl": resp.ttl,
            "window": resp[TCP].window,
            "options": resp[TCP].options,
            "flags": resp[TCP].flags,
            "seq": resp[TCP].seq,
            "ack": resp[TCP].ack,
            "sport": resp[TCP].sport,
            "dport": resp[TCP].dport,
        }
        # OS guess
        os_guess = "Unknown"
        if resp.ttl >= 128:
            os_guess = "Windows (likely)"
        elif resp.ttl >= 64:
            os_guess = "Linux/Unix (likely)"
        result["os_guess"] = os_guess
        return result
    except Exception as e:
        return {"error": str(e)}

def port_scan(ip: str, ports=None):
    from scapy.all import IP, TCP, sr1, conf
    import random, socket
    conf.verb = 0
    if not ports:
        ports = [22, 80, 443]
    random.shuffle(ports)
    results = {}
    for port in ports:
        pkt = IP(dst=ip)/TCP(dport=port, flags='S')
        resp = sr1(pkt, timeout=1)
        banner = None
        if resp is None:
            results[port] = {'status': 'Filtered/No response', 'banner': None}
        elif resp.haslayer(TCP):
            if resp[TCP].flags == 0x12:
                results[port] = {'status': 'Open', 'banner': None}
                # Try banner grabbing for common ports
                try:
                    if port in [80, 8080, 8000, 443]:
                        s = socket.create_connection((ip, port), timeout=2)
                        s.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
                        banner = s.recv(1024).decode(errors='ignore')
                        s.close()
                        results[port]['banner'] = banner.strip()
                    elif port == 22:
                        s = socket.create_connection((ip, port), timeout=2)
                        banner = s.recv(1024).decode(errors='ignore')
                        s.close()
                        results[port]['banner'] = banner.strip()
                except Exception:
                    pass
                # Send RST to close connection
                rst_pkt = IP(dst=ip)/TCP(dport=port, flags='R')
                sr1(rst_pkt, timeout=0.5)
            elif resp[TCP].flags == 0x14:
                results[port] = {'status': 'Closed', 'banner': None}
            else:
                results[port] = {'status': f'Other (flags={resp[TCP].flags})', 'banner': None}
        else:
            results[port] = {'status': 'Unknown response', 'banner': None}
    return results


def bluetooth_beacon():
    try:
        import bluetooth
        nearby_devices = bluetooth.discover_devices(duration=8, lookup_names=True, lookup_class=True)
        if not nearby_devices:
            return {"info": "No Bluetooth devices found."}
        devices = []
        for addr, name, device_class in nearby_devices:
            devices.append({"address": addr, "name": name, "class": device_class})
        return devices
    except Exception as e:
        return {"error": str(e)}

def bluetooth_track(target_addr, duration=8):
    """
    Track a specific Bluetooth device by address. Returns RSSI if available, or presence/absence, and attempts multiple scans.
    """
    try:
        import bluetooth
        import time
        found = False
        rssi = None
        last_seen = None
        for attempt in range(duration):
            nearby_devices = bluetooth.discover_devices(duration=2, lookup_names=True, lookup_class=True)
            for addr, name, device_class in nearby_devices:
                if addr.lower() == target_addr.lower():
                    found = True
                    last_seen = {"address": addr, "name": name, "class": device_class}
                    # Try to get RSSI using hcitool (Linux only)
                    try:
                        import subprocess
                        output = subprocess.check_output(["hcitool", "rssi", addr], stderr=subprocess.STDOUT, text=True)
                        if "RSSI return value" in output:
                            rssi = int(output.strip().split()[-1])
                    except Exception:
                        pass
                    last_seen["rssi"] = rssi
                    last_seen["status"] = "Device found"
                    return last_seen
            time.sleep(1)
        return {"address": target_addr, "status": "Device not found nearby", "last_seen": last_seen}
    except Exception as e:
        return {"error": str(e)}
