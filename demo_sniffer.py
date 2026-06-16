#!/usr/bin/env python3
"""
Network Sniffer – DEMO MODE
Simulates captured packets to show the output format.
Works WITHOUT root privileges (no real network capture).
Run with: python3 demo_sniffer.py
"""

import struct
import socket
import time
import random
from datetime import datetime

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

SERVICES = {
    22: 'SSH', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS',
    3306: 'MySQL', 3389: 'RDP', 8080: 'HTTP-Alt',
}

def svc(port):
    s = SERVICES.get(port, '')
    return f" ({s})" if s else ""

def sep(ch='─', w=70): return ch * w

def hex_dump(data, max_bytes=32):
    data = bytes(data)[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_p = ' '.join(f'{b:02x}' for b in chunk)
        asc_p = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"    {i:04x}  {hex_p:<47}  {asc_p}")
    return '\n'.join(lines)


# ─────────────────────────────────────────────
# Simulated packet data
# ─────────────────────────────────────────────
DEMO_PACKETS = [
    {
        "desc": "HTTP GET Request",
        "eth": {"src": "AA:BB:CC:DD:EE:01", "dst": "FF:FF:FF:FF:FF:FF"},
        "ip":  {"src": "192.168.1.10", "dst": "93.184.216.34", "ttl": 64, "proto": "TCP (6)"},
        "transport": "TCP",
        "src_port": 54321, "dst_port": 80,
        "seq": 1000000, "ack": 0,
        "flags": ["SYN"],
        "payload_text": "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Python/3.11\r\n\r\n",
    },
    {
        "desc": "HTTPS Response",
        "eth": {"src": "FF:FF:FF:FF:FF:FF", "dst": "AA:BB:CC:DD:EE:01"},
        "ip":  {"src": "93.184.216.34", "dst": "192.168.1.10", "ttl": 54, "proto": "TCP (6)"},
        "transport": "TCP",
        "src_port": 443, "dst_port": 54321,
        "seq": 2000000, "ack": 1000001,
        "flags": ["SYN", "ACK"],
        "payload_bytes": bytes([0x16, 0x03, 0x03, 0x00, 0x31, 0x02, 0x00, 0x00,
                                 0x2d, 0x03, 0x03, 0xde, 0xad, 0xbe, 0xef, 0x00]),
    },
    {
        "desc": "DNS Query (UDP)",
        "eth": {"src": "AA:BB:CC:DD:EE:01", "dst": "00:11:22:33:44:55"},
        "ip":  {"src": "192.168.1.10", "dst": "8.8.8.8", "ttl": 64, "proto": "UDP (17)"},
        "transport": "UDP",
        "src_port": 51234, "dst_port": 53,
        "length": 33,
        "payload_text": "Query: www.google.com (Type A)",
    },
    {
        "desc": "ICMP Echo Request (Ping)",
        "eth": {"src": "AA:BB:CC:DD:EE:01", "dst": "00:11:22:33:44:55"},
        "ip":  {"src": "192.168.1.10", "dst": "192.168.1.1", "ttl": 64, "proto": "ICMP (1)"},
        "transport": "ICMP",
        "icmp_type": 8, "icmp_name": "Echo Request (Ping)",
        "code": 0, "checksum": "0xa2b4",
        "payload_bytes": bytes(range(32)),
    },
    {
        "desc": "SSH Data Transfer",
        "eth": {"src": "AA:BB:CC:DD:EE:01", "dst": "00:11:22:33:44:55"},
        "ip":  {"src": "192.168.1.10", "dst": "10.0.0.5", "ttl": 64, "proto": "TCP (6)"},
        "transport": "TCP",
        "src_port": 41234, "dst_port": 22,
        "seq": 3000000, "ack": 3000050,
        "flags": ["PSH", "ACK"],
        "payload_bytes": bytes([0x00, 0x00, 0x01, 0x0c, 0x06, 0x14, 0x00, 0x00,
                                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    },
    {
        "desc": "ICMP Echo Reply",
        "eth": {"src": "00:11:22:33:44:55", "dst": "AA:BB:CC:DD:EE:01"},
        "ip":  {"src": "192.168.1.1", "dst": "192.168.1.10", "ttl": 64, "proto": "ICMP (1)"},
        "transport": "ICMP",
        "icmp_type": 0, "icmp_name": "Echo Reply",
        "code": 0, "checksum": "0xb2c5",
        "payload_bytes": bytes(range(32)),
    },
    {
        "desc": "MySQL Query",
        "eth": {"src": "AA:BB:CC:DD:EE:01", "dst": "00:11:22:33:44:55"},
        "ip":  {"src": "192.168.1.10", "dst": "10.0.0.20", "ttl": 64, "proto": "TCP (6)"},
        "transport": "TCP",
        "src_port": 52000, "dst_port": 3306,
        "seq": 5000000, "ack": 5000001,
        "flags": ["PSH", "ACK"],
        "payload_text": "SELECT * FROM users WHERE id = 1;",
    },
]


def display_packet(pkt_data, number):
    ts = datetime.now().strftime('%H:%M:%S.%f')[:-3]

    print(f"\n{C.BOLD}{C.CYAN}{sep('═')}{C.RESET}")
    print(f"{C.BOLD}  PACKET #{number}  │  {ts}  │  {C.YELLOW}{pkt_data['desc']}{C.RESET}")
    print(f"{C.CYAN}{sep('═')}{C.RESET}")

    # Ethernet
    eth = pkt_data['eth']
    print(f"{C.BLUE}  [ETHERNET]{C.RESET}")
    print(f"    Src MAC  : {eth['src']}")
    print(f"    Dst MAC  : {eth['dst']}")

    # IP
    ip = pkt_data['ip']
    print(f"{C.GREEN}  [IPv4]{C.RESET}")
    print(f"    Src IP   : {C.YELLOW}{ip['src']}{C.RESET}")
    print(f"    Dst IP   : {C.YELLOW}{ip['dst']}{C.RESET}")
    print(f"    TTL      : {ip['ttl']}")
    print(f"    Protocol : {ip['proto']}")

    transport = pkt_data['transport']

    if transport == "TCP":
        flags_str = ' '.join(pkt_data['flags']) or 'NONE'
        print(f"{C.HEADER}  [TCP]{C.RESET}")
        print(f"    Src Port : {pkt_data['src_port']}{svc(pkt_data['src_port'])}")
        print(f"    Dst Port : {pkt_data['dst_port']}{svc(pkt_data['dst_port'])}")
        print(f"    Seq      : {pkt_data['seq']}")
        print(f"    Ack      : {pkt_data['ack']}")
        print(f"    Flags    : {C.RED}{flags_str}{C.RESET}")

        if 'payload_text' in pkt_data:
            print(f"    {C.CYAN}[Payload – Text]{C.RESET}")
            for line in pkt_data['payload_text'].strip().split('\n')[:5]:
                print(f"      {line}")
        elif 'payload_bytes' in pkt_data:
            print(f"    {C.CYAN}[Payload – {len(pkt_data['payload_bytes'])} bytes]{C.RESET}")
            print(hex_dump(pkt_data['payload_bytes']))

    elif transport == "UDP":
        print(f"{C.HEADER}  [UDP]{C.RESET}")
        print(f"    Src Port : {pkt_data['src_port']}{svc(pkt_data['src_port'])}")
        print(f"    Dst Port : {pkt_data['dst_port']}{svc(pkt_data['dst_port'])}")
        print(f"    Length   : {pkt_data['length']} bytes")
        if 'payload_text' in pkt_data:
            print(f"    {C.CYAN}[Payload – Text]{C.RESET}")
            print(f"      {pkt_data['payload_text']}")

    elif transport == "ICMP":
        print(f"{C.HEADER}  [ICMP]{C.RESET}")
        print(f"    Type     : {pkt_data['icmp_type']} – {pkt_data['icmp_name']}")
        print(f"    Code     : {pkt_data['code']}")
        print(f"    Checksum : {pkt_data['checksum']}")
        if 'payload_bytes' in pkt_data:
            print(f"    {C.CYAN}[Payload – {len(pkt_data['payload_bytes'])} bytes]{C.RESET}")
            print(hex_dump(pkt_data['payload_bytes']))


def main():
    print(f"{C.BOLD}{C.CYAN}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║         NETWORK SNIFFER – DEMO MODE (No Root Required)          ║")
    print("║  Simulates: TCP / UDP / ICMP packets with real-world examples   ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{C.RESET}")
    print(f"{C.GREEN}[*] Demo started – showing {len(DEMO_PACKETS)} sample packets...{C.RESET}")
    print(f"{C.YELLOW}[*] For live capture use:  sudo python3 sniffer.py{C.RESET}")

    try:
        for i, pkt in enumerate(DEMO_PACKETS, 1):
            display_packet(pkt, i)
            time.sleep(0.8)

        print(f"\n{C.BOLD}{sep('═')}{C.RESET}")
        print(f"{C.BOLD}  DEMO COMPLETE  –  {len(DEMO_PACKETS)} packets shown{C.RESET}")
        print(sep('═'))
        print(f"  TCP   : {sum(1 for p in DEMO_PACKETS if p['transport']=='TCP')}")
        print(f"  UDP   : {sum(1 for p in DEMO_PACKETS if p['transport']=='UDP')}")
        print(f"  ICMP  : {sum(1 for p in DEMO_PACKETS if p['transport']=='ICMP')}")
        print(sep('═'))

    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}[*] Demo stopped.{C.RESET}")


if __name__ == '__main__':
    main()
