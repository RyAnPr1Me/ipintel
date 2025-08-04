
import argparse
import core

def main():
    parser = argparse.ArgumentParser(description="Find out more about any IP address.")
    parser.add_argument("ip", help="The IP address you want to look up.")
    args = parser.parse_args()

    ip = args.ip
    print(f"\nIP Address Report for {ip}")
    print("="*40)

    geo = core.geolocate_ip(ip)
    if geo and geo.get("country"):
        print(f"Where is it? {geo.get('city', '-')}, {geo.get('regionName', '-')}, {geo.get('country', '-')} {geo.get('zip', '')}")
        print(f"Internet Provider: {geo.get('isp', '-')} (Org: {geo.get('org', '-')})")
        print(f"Network Number: {geo.get('as', '-')}")
        print(f"Map: {geo.get('maps_link', '-')}")
    else:
        print("Location: Sorry, we couldn't find this location.")

    rdns = core.reverse_dns(ip)
    if rdns and rdns.get("hostname"):
        print(f"Hostname (reverse DNS): {rdns['hostname']}")
    else:
        print("Hostname: Not found.")

    ping = core.ping_ip(ip)
    if isinstance(ping, dict) and ping.get("avg_latency"):
        print(f"Ping (response time): {ping['avg_latency']}")
    else:
        print("Ping: No response or unreachable.")

    dnsbl = core.check_dnsbl(ip)
    if dnsbl:
        listed = [k for k, v in dnsbl.items() if v]
        if listed:
            print(f"Warning: This IP is on these blocklists: {', '.join(listed)}")
        else:
            print("This IP is not on any major blocklists.")
    else:
        print("Blocklist check: Not available.")

    whois = core.whois_ip(ip)
    if whois and whois.get("asn"):
        print(f"Network Owner: {whois.get('asn_description', '-')}")
        net = whois.get('network', {})
        if net:
            print(f"Network Range: {net.get('start_address', '-')} - {net.get('end_address', '-')}")
    else:
        print("Network owner info: Not found.")

    pdns = core.passive_dns_history(ip)
    if pdns and isinstance(pdns, dict) and pdns.get('info'):
        print(f"Passive DNS: {pdns['info']} More: {pdns.get('url', '')}")

    bgp = core.bgp_info(ip)
    if bgp and isinstance(bgp, dict) and bgp.get('asn'):
        print(f"BGP/Internet Routing: ASN {bgp.get('asn')} ({bgp.get('asn_description', '-')})")
        print(f"BGP Network: {bgp.get('cidr', '-')} Name: {bgp.get('name', '-')} Type: {bgp.get('type', '-')}")

    print("\nFor more details, see the documentation or advanced mode.")

if __name__ == "__main__":
    main()
