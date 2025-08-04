
# IPIntel CLI Help

## How to Use

```sh
python cli.py <ip-address>
```

Replace `<ip-address>` with the address you want to look up.

## Example

```sh
python cli.py 8.8.8.8
```

## Bluetooth Tracking (Optional)

To scan for nearby Bluetooth devices (if supported and if your CLI has this feature):

```sh
python cli.py --bluetooth
```

If you see "command not found" or an error, this means the Bluetooth feature is not enabled in your version of the CLI. Make sure your `cli.py` includes support for the `--bluetooth` option. See the documentation or ask for help to enable this feature.

This will list visible Bluetooth devices near your computer. (Requires Bluetooth hardware and may need admin rights.)

## What You Get


The tool will show you:

- **Where is it?**
  - City, region, country, and zip code (if available)
- **Internet Provider**
  - Name of the company providing internet to this IP
  - Organization (if available)
- **Network Number**
  - The ASN (Autonomous System Number) for the IP
- **Map Link**
  - A link to view the location on a map (if available)
- **Hostname (reverse DNS)**
  - The main name for this IP, if it has one
- **Ping (response time)**
  - How quickly the IP responds to a ping
- **Blocklist Status**
  - If the IP is on any major blocklists (DNSBL)
- **Network Owner**
  - The company or group that owns the network
- **Network Range**
  - The range of IPs in this network (if available)
- **Passive DNS History**
  - Past DNS records for this IP (if available)
- **BGP/Internet Routing Info**
  - Details about how this IP is routed on the internet (if available)

- **Bluetooth Tracking**
  - Lists visible Bluetooth devices near your computer (if supported and enabled)

## Troubleshooting

If you see errors about missing modules, run:

```sh
pip install -r requirements.txt
```

If you get permission or network errors, try running as administrator or check your internet connection.

## More


For advanced features, see the documentation or use advanced mode.

**Note:** Bluetooth tracking may not work on all systems. You may need to run as administrator or install extra drivers. Use responsibly and legally.
