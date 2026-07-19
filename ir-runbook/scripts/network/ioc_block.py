"""
ioc_block.py - IR IOC Firewall Block Rule Generator
Generates block rules in iptables, Windows Firewall, Cisco ACL, and generic formats.

Usage:
  python ioc_block.py --ips "1.2.3.4,5.6.7.8" --domains "evil.com" --incident INC-001
  python ioc_block.py --file iocs.txt --format windows --output rules/
  python ioc_block.py --ips "1.2.3.4" --format all --output reports/
"""
import argparse, ipaddress, os, re, sys
from datetime import datetime
from urllib.parse import urlparse

IP_RE     = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$')
DOMAIN_RE = re.compile(r'^(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}$')
URL_RE    = re.compile(r'^https?://')

def classify(ioc):
    ioc = ioc.strip()
    if not ioc or ioc.startswith('#'): return ('skip', ioc)
    if URL_RE.match(ioc):
        host = urlparse(ioc).netloc.split(':')[0]
        ioc = host
    if IP_RE.match(ioc):
        try: ipaddress.ip_network(ioc, strict=False); return ('ip', ioc)
        except: pass
    if DOMAIN_RE.match(ioc):
        return ('domain', ioc.lower())
    return ('unknown', ioc)

def parse_iocs(ips_str='', domains_str='', file_path='', use_stdin=False):
    result = {'ips': [], 'domains': []}
    for ip in (ips_str or '').split(','):
        t, v = classify(ip.strip())
        if t == 'ip': result['ips'].append(v)
    for d in (domains_str or '').split(','):
        t, v = classify(d.strip())
        if t == 'domain': result['domains'].append(v)
    lines = []
    if file_path:
        with open(file_path) as f: lines = f.readlines()
    elif use_stdin:
        lines = sys.stdin.readlines()
    for line in lines:
        t, v = classify(line)
        if t in result: result[t].append(v)
    for k in result: result[k] = sorted(set(result[k]))
    return result

def gen_iptables(ips, domains, inc):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M')
    out = [f"#!/usr/bin/env bash", f"# IR Block Rules - iptables | Incident: {inc} | {ts}", ""]
    if ips:
        out.append("# IP BLOCKS")
        for ip in ips:
            out.append(f'iptables -I INPUT  1 -s {ip} -j DROP -m comment --comment "IR-{inc}"')
            out.append(f'iptables -I OUTPUT 1 -d {ip} -j DROP -m comment --comment "IR-{inc}"')
        out.append("")
    if domains:
        out += ["# DOMAIN BLOCKS (add to /etc/hosts)", "cat >> /etc/hosts << 'HOSTS'"]
        for d in domains: out += [f"0.0.0.0  {d}", f"0.0.0.0  www.{d}"]
        out += ["HOSTS", ""]
    out.append(f'echo "Block rules applied for incident {inc}"')
    return "\n".join(out)

def gen_windows(ips, domains, inc):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M')
    out = [f"REM IR Block Rules - Windows Firewall | Incident: {inc} | {ts}", f"REM Run as Administrator", ""]
    if ips:
        out.append("REM IP BLOCKS")
        ip_list = ",".join(ips)
        out.append(f'netsh advfirewall firewall add rule name="IR-{inc}-IN"  dir=in  action=block remoteip="{ip_list}"')
        out.append(f'netsh advfirewall firewall add rule name="IR-{inc}-OUT" dir=out action=block remoteip="{ip_list}"')
        out.append("")
    if domains:
        out.append("REM DOMAIN BLOCKS - add to C:\\Windows\\System32\\drivers\\etc\\hosts")
        for d in domains: out += [f"REM echo 0.0.0.0  {d} >> C:\\Windows\\System32\\drivers\\etc\\hosts"]
    return "\n".join(out)

def gen_cisco(ips, domains, inc):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M')
    out = [f"! IR Block Rules - Cisco ACL | Incident: {inc} | {ts}", "", f"ip access-list extended IR-BLOCK-{inc}"]
    for ip in ips:
        if '/' in ip:
            net = ipaddress.ip_network(ip, strict=False)
            wc  = str(ipaddress.ip_address(int(net.hostmask)))
            out += [f"  deny ip {net.network_address} {wc} any", f"  deny ip any {net.network_address} {wc}"]
        else:
            out += [f"  deny ip host {ip} any", f"  deny ip any host {ip}"]
    out.append("  permit ip any any")
    if domains:
        out += ["", "! DOMAINS - push to DNS filter:"] + [f"!   BLOCK: {d}" for d in domains]
    return "\n".join(out)

def gen_generic(ips, domains, inc):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M')
    out = [f"# IR IOC Block List | Incident: {inc} | {ts}", ""]
    if ips:   out += ["# IPs to block"] + ips + [""]
    if domains: out += ["# Domains to block"] + domains + [""]
    return "\n".join(out)

GENERATORS = {'iptables': gen_iptables, 'windows': gen_windows, 'cisco': gen_cisco, 'generic': gen_generic}
EXT_MAP    = {'iptables': '.sh', 'windows': '.bat', 'cisco': '.txt', 'generic': '.txt'}

def main():
    p = argparse.ArgumentParser(description="IR IOC Block Rule Generator")
    p.add_argument("--ips",      default="")
    p.add_argument("--domains",  default="")
    p.add_argument("--file",     default="")
    p.add_argument("--stdin",    action="store_true")
    p.add_argument("--format",   default="all", choices=["iptables","windows","cisco","generic","all"])
    p.add_argument("--output",   default=".")
    p.add_argument("--incident", default="IR-UNKNOWN")
    args = p.parse_args()

    iocs = parse_iocs(args.ips, args.domains, args.file, args.stdin)
    if not iocs['ips'] and not iocs['domains']:
        print("ERROR: No valid IOCs. Use --ips, --domains, --file, or --stdin."); sys.exit(1)

    print(f"\n[*] IOC Block Generator — {args.incident}")
    print(f"    IPs: {len(iocs['ips'])}  Domains: {len(iocs['domains'])}")

    formats = list(GENERATORS) if args.format == "all" else [args.format]
    for fmt in formats:
        rules = GENERATORS[fmt](iocs['ips'], iocs['domains'], args.incident)
        if os.path.isdir(args.output):
            path = os.path.join(args.output, f"{args.incident}_block_{fmt}{EXT_MAP[fmt]}")
        else:
            path = args.output
        with open(path, 'w') as f: f.write(rules)
        print(f"    [{fmt.upper():<10}] Saved: {path}")
    print()

if __name__ == "__main__":
    main()
