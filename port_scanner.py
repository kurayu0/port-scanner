#!/usr/bin/env python3
"""
Simple multi-threaded TCP port scanner.
Usage examples:
  python3 port_scanner.py --host 192.168.1.10 --start 1 --end 1024 --threads 100
  python3 port_scanner.py --host example.com --ports 22,80,443
"""

import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# A small map of common ports -> service names
COMMON_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
    143: "IMAP", 161: "SNMP", 194: "IRC", 443: "HTTPS", 445: "Microsoft-DS",
    587: "SMTP (submission)", 631: "IPP", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-alt"
}

def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if port is open on host, False otherwise."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            return result == 0
    except socket.gaierror:
        # Hostname could not be resolved
        raise
    except Exception:
        return False

def parse_ports(ports_str: str):
    """Parse port input like '22,80,443' or ranges '1-1024' or mixed '22,80-90'."""
    ports = set()
    pieces = ports_str.split(',')
    for p in pieces:
        p = p.strip()
        if '-' in p:
            a, b = p.split('-', 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            ports.add(int(p))
    return sorted(ports)

def main():
    parser = argparse.ArgumentParser(description="Simple multi-threaded TCP port scanner.")
    parser.add_argument("--host", required=True, help="Target host (IP or hostname).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ports", help="Comma-separated ports or ranges, e.g. '22,80,8000-8100'")
    group.add_argument("--start", type=int, help="Start port (use with --end)")
    parser.add_argument("--end", type=int, help="End port (use with --start)")
    parser.add_argument("--threads", type=int, default=100, help="Number of worker threads (default 100)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds (default 1.0)")
    args = parser.parse_args()

    # Resolve host
    try:
        target_ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.host}")
        return

    # Build port list
    if args.ports:
        ports = parse_ports(args.ports)
    else:
        start = args.start
        end = args.end if args.end is not None else start
        if start < 1 or end > 65535 or start > end:
            print("[!] Invalid port range. Ports must be between 1 and 65535.")
            return
        ports = list(range(start, end + 1))

    print(f"Scanning {args.host} ({target_ip}) ports: {ports[0]}-{ports[-1]} (threads={args.threads})\n")

    open_ports = []

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_port = {executor.submit(scan_port, target_ip, port, args.timeout): port for port in ports}
        try:
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open = future.result()
                except Exception as e:
                    print(f"[!] Error scanning port {port}: {e}")
                    continue
                if is_open:
                    svc = COMMON_PORTS.get(port, "")
                    open_ports.append((port, svc))
                    if svc:
                        print(f"[+] {port}/tcp OPEN  ({svc})")
                    else:
                        print(f"[+] {port}/tcp OPEN")
        except KeyboardInterrupt:
            print("\n[!] Scan interrupted by user.")
            return

    if not open_ports:
        print("\nNo open ports found.")
    else:
        print("\nSummary of open ports:")
        for p, svc in sorted(open_ports):
            if svc:
                print(f"  - {p}/tcp : {svc}")
            else:
                print(f"  - {p}/tcp : unknown service")