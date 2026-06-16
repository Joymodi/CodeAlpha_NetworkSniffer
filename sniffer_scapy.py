#!/usr/bin/env python3
"""
Network Sniffer using Scapy
More powerful alternative to the raw socket sniffer.
Requires: pip install scapy
Run with: sudo python3 sniffer_scapy.py
"""

import sys
import os
import time
from datetime import datetime

# ── Dependency check ──────────────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, Ether
    from scapy.layers.dns import DNS
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    print("[ERROR] Scapy is not installed.")
    print("        Install it with:  pip install scapy")
    sys.exit(1)

# ─────────────────────────────────────────────
# Color codes
# ─────────────────────────────────────────────
class C:
    HEADER = '\033[95m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    RED    = '\033[91m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'

# ─────────────────────────────────────────────
# Globals
# ─────────────────────────────────────────────
packet_count = 0
start_time   = None
stats        = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'Other': 0, 'bytes': 0}

SERVICES = {
    20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
    25: 'SMTP', 53: 'DNS', 67: 'DHCP', 80: 'HTTP',
    110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
    3306: 'MySQL', 3389: 'RDP', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
}

def svc(port):
    s = SERVICES.get(port, '')
    return f" ({s})" if s else ""


# ─────────────────────────────────────────────
# Payload formatter
# ─────────────────────────────────────────────
def hex_dump(data, max_bytes=64):
    data = bytes(data)[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_p = ' '.join(f'{b:02x}' for b in chunk)
        asc_p = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"    {i:04x}  {hex_p:<47}  {asc_p}")
    return '\n'.join(lines)


def show_payload(raw):
    if not raw:
        return
    data = bytes(raw)
    try:
        text = data.decode('utf-8', errors='strict')
        if sum(1 for c in text if c.isprintable()) / max(len(text), 1) > 0.75:
            preview = text.strip()[:300]
            print(f"    {C.CYAN}[Payload – Text]{C.RESET}")
            for line in preview.split('\n')[:8]:
                print(f"      {line}")
            return
    except Exception:
        pass
    print(f"    {C.CYAN}[Payload – {len(data)} bytes]{C.RESET}")
    print(hex_dump(data))


# ─────────────────────────────────────────────
# Packet callback
# ─────────────────────────────────────────────
def process_packet(pkt):
    global packet_count
    packet_count += 1
    stats['bytes'] += len(pkt)
    ts = datetime.now().strftime('%H:%M:%S.%f')[:-3]

    print(f"\n{C.BOLD}{C.CYAN}{'═'*70}{C.RESET}")
    print(f"{C.BOLD}  PACKET #{packet_count}  │  {ts}{C.RESET}")
    print(f"{C.CYAN}{'═'*70}{C.RESET}")

    # ── Ethernet ──
    if Ether in pkt:
        eth = pkt[Ether]
        print(f"{C.BLUE}  [ETHERNET]{C.RESET}")
        print(f"    Src MAC  : {eth.src.upper()}")
        print(f"    Dst MAC  : {eth.dst.upper()}")

    # ── IPv4 ──
    if IP in pkt:
        ip = pkt[IP]
        print(f"{C.GREEN}  [IPv4]{C.RESET}")
        print(f"    Src IP   : {C.YELLOW}{ip.src}{C.RESET}")
        print(f"    Dst IP   : {C.YELLOW}{ip.dst}{C.RESET}")
        print(f"    TTL      : {ip.ttl}")
        print(f"    Protocol : {ip.proto}")

        # ── TCP ──
        if TCP in pkt:
            stats['TCP'] += 1
            tcp = pkt[TCP]
            flags = []
            if tcp.flags & 0x02: flags.append('SYN')
            if tcp.flags & 0x10: flags.append('ACK')
            if tcp.flags & 0x01: flags.append('FIN')
            if tcp.flags & 0x04: flags.append('RST')
            if tcp.flags & 0x08: flags.append('PSH')
            if tcp.flags & 0x20: flags.append('URG')

            print(f"{C.HEADER}  [TCP]{C.RESET}")
            print(f"    Src Port : {tcp.sport}{svc(tcp.sport)}")
            print(f"    Dst Port : {tcp.dport}{svc(tcp.dport)}")
            print(f"    Seq      : {tcp.seq}")
            print(f"    Ack      : {tcp.ack}")
            print(f"    Flags    : {C.RED}{' '.join(flags) or 'NONE'}{C.RESET}")
            print(f"    Win Size : {tcp.window}")

            # HTTP detection
            if HTTPRequest in pkt:
                hr = pkt[HTTPRequest]
                print(f"    {C.CYAN}[HTTP Request]{C.RESET}")
                print(f"      Method : {hr.Method.decode()}")
                print(f"      Path   : {hr.Path.decode()}")
                if hasattr(hr, 'Host'):
                    print(f"      Host   : {hr.Host.decode()}")
            elif HTTPResponse in pkt:
                hr = pkt[HTTPResponse]
                print(f"    {C.CYAN}[HTTP Response] Status: {hr.Status_Code.decode()}{C.RESET}")
            elif Raw in pkt:
                show_payload(pkt[Raw].load)

        # ── UDP ──
        elif UDP in pkt:
            stats['UDP'] += 1
            udp = pkt[UDP]
            print(f"{C.HEADER}  [UDP]{C.RESET}")
            print(f"    Src Port : {udp.sport}{svc(udp.sport)}")
            print(f"    Dst Port : {udp.dport}{svc(udp.dport)}")
            print(f"    Length   : {udp.len} bytes")

            # DNS detection
            if DNS in pkt:
                dns = pkt[DNS]
                print(f"    {C.CYAN}[DNS]{C.RESET}")
                if dns.qr == 0 and dns.qdcount > 0:
                    for i in range(dns.qdcount):
                        try:
                            qname = dns.qd.qname.decode()
                            print(f"      Query : {qname}")
                        except Exception:
                            pass
                else:
                    print(f"      Answers : {dns.ancount}")
            elif Raw in pkt:
                show_payload(pkt[Raw].load)

        # ── ICMP ──
        elif ICMP in pkt:
            stats['ICMP'] += 1
            icmp = pkt[ICMP]
            type_names = {
                0: 'Echo Reply', 3: 'Destination Unreachable',
                8: 'Echo Request (Ping)', 11: 'Time Exceeded',
            }
            tname = type_names.get(icmp.type, f"Type {icmp.type}")
            print(f"{C.HEADER}  [ICMP]{C.RESET}")
            print(f"    Type     : {icmp.type} – {tname}")
            print(f"    Code     : {icmp.code}")
            if Raw in pkt:
                show_payload(pkt[Raw].load)

        else:
            stats['Other'] += 1
            print(f"  [OTHER PROTOCOL: {ip.proto}]  {len(bytes(pkt))} bytes")
    else:
        stats['Other'] += 1
        print(f"  [NON-IP PACKET]  {len(bytes(pkt))} bytes")


# ─────────────────────────────────────────────
# Stats on exit
# ─────────────────────────────────────────────
def print_stats():
    elapsed = time.time() - start_time if start_time else 0
    print(f"\n{C.BOLD}{'═'*70}{C.RESET}")
    print(f"{C.BOLD}  CAPTURE STATISTICS{C.RESET}")
    print('─'*70)
    print(f"  Total Packets : {packet_count}")
    print(f"  TCP           : {stats['TCP']}")
    print(f"  UDP           : {stats['UDP']}")
    print(f"  ICMP          : {stats['ICMP']}")
    print(f"  Other         : {stats['Other']}")
    print(f"  Total Bytes   : {stats['bytes']:,}")
    print(f"  Duration      : {elapsed:.1f}s")
    print('═'*70)


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
def main():
    global start_time

    print(f"{C.BOLD}{C.CYAN}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║         NETWORK SNIFFER (Scapy)  –  Advanced Edition            ║")
    print("║  Captures: Ethernet → IPv4 → TCP/UDP/ICMP + DNS + HTTP          ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{C.RESET}")

    if os.name != 'nt' and os.geteuid() != 0:
        print(f"{C.RED}[ERROR] Scapy requires root privileges.")
        print(f"        Run with:  sudo python3 sniffer_scapy.py{C.RESET}")
        sys.exit(1)

    print(f"{C.GREEN}[*] Scapy sniffer started. Press Ctrl+C to stop.{C.RESET}\n")
    start_time = time.time()

    try:
        sniff(prn=process_packet, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        print(f"\n{C.YELLOW}[*] Capture stopped.{C.RESET}")
        print_stats()


if __name__ == '__main__':
    main()
