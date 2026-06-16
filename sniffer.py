#!/usr/bin/env python3
"""
Basic Network Sniffer
Captures and analyzes network traffic packets.
Displays: Source/Destination IPs, Protocols, and Payloads.
Works on Windows (Admin), Linux and macOS (sudo).
"""

import socket
import struct
import sys
import os
import time
from datetime import datetime

# ─────────────────────────────────────────────
# Color codes
# ─────────────────────────────────────────────
class Colors:
    HEADER    = '\033[95m'
    BLUE      = '\033[94m'
    CYAN      = '\033[96m'
    GREEN     = '\033[92m'
    YELLOW    = '\033[93m'
    RED       = '\033[91m'
    BOLD      = '\033[1m'
    RESET     = '\033[0m'

# Enable ANSI colors on Windows 10+
if os.name == 'nt':
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)

# ─────────────────────────────────────────────
# Protocol / service maps
# ─────────────────────────────────────────────
PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP",
    41: "IPv6", 47: "GRE", 50: "ESP", 89: "OSPF",
}

SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

ICMP_TYPES = {
    0: "Echo Reply", 3: "Destination Unreachable",
    8: "Echo Request (Ping)", 11: "Time Exceeded",
}

packet_count = 0
start_time   = None
stats        = {'tcp': 0, 'udp': 0, 'icmp': 0, 'other': 0, 'bytes': 0}


# ─────────────────────────────────────────────
# Parsers
# ─────────────────────────────────────────────
def parse_ethernet(raw):
    dst, src, proto = struct.unpack('!6s6sH', raw[:14])
    return (
        ':'.join(f'{b:02x}' for b in dst).upper(),
        ':'.join(f'{b:02x}' for b in src).upper(),
        socket.htons(proto),
        raw[14:]
    )

def parse_ipv4(raw):
    ihl     = (raw[0] & 0xF) * 4
    version = raw[0] >> 4
    ttl     = raw[8]
    proto   = raw[9]
    src     = socket.inet_ntoa(raw[12:16])
    dst     = socket.inet_ntoa(raw[16:20])
    return version, ihl, ttl, proto, src, dst, raw[ihl:]

def parse_tcp(raw):
    sp, dp, seq, ack, off_fl = struct.unpack('!HHLLH', raw[:14])
    offset = (off_fl >> 12) * 4
    fl = off_fl & 0x3F
    flags = []
    if fl & 0x20: flags.append('URG')
    if fl & 0x10: flags.append('ACK')
    if fl & 0x08: flags.append('PSH')
    if fl & 0x04: flags.append('RST')
    if fl & 0x02: flags.append('SYN')
    if fl & 0x01: flags.append('FIN')
    return sp, dp, seq, ack, flags, raw[offset:]

def parse_udp(raw):
    sp, dp, length = struct.unpack('!HHH', raw[:6])
    return sp, dp, length, raw[8:]

def parse_icmp(raw):
    t, code, csum = struct.unpack('!BBH', raw[:4])
    return t, ICMP_TYPES.get(t, f"Type {t}"), code, csum, raw[4:]


# ─────────────────────────────────────────────
# Display helpers
# ─────────────────────────────────────────────
def svc(port):
    s = SERVICES.get(port, '')
    return f" ({s})" if s else ""

def sep(ch='─', w=70): return ch * w

def hex_dump(data, max_b=48):
    data = bytes(data)[:max_b]
    lines = []
    for i in range(0, len(data), 16):
        ch  = data[i:i+16]
        hp  = ' '.join(f'{b:02x}' for b in ch)
        ap  = ''.join(chr(b) if 32 <= b < 127 else '.' for b in ch)
        lines.append(f"    {i:04x}  {hp:<47}  {ap}")
    if len(bytes(data)) == max_b:
        lines.append(f"    ... (first {max_b} bytes shown)")
    return '\n'.join(lines)

def show_payload(data):
    if not data: return
    try:
        text = data.decode('utf-8', errors='strict')
        if sum(1 for c in text if c.isprintable()) / max(len(text),1) > 0.75:
            print(f"    {Colors.CYAN}[Payload – Text]{Colors.RESET}")
            for line in text.strip()[:300].split('\n')[:6]:
                print(f"      {line}")
            return
    except Exception:
        pass
    print(f"    {Colors.CYAN}[Payload – {len(data)} bytes]{Colors.RESET}")
    print(hex_dump(data))

def hdr(count, ts):
    print(f"\n{Colors.BOLD}{Colors.CYAN}{sep('═')}{Colors.RESET}")
    print(f"{Colors.BOLD}  PACKET #{count}  │  {ts}{Colors.RESET}")
    print(f"{Colors.CYAN}{sep('═')}{Colors.RESET}")

def print_ip(ver, ihl, ttl, proto, src, dst):
    pname = PROTOCOLS.get(proto, f"Proto-{proto}")
    print(f"{Colors.GREEN}  [IPv4]{Colors.RESET}")
    print(f"    Src IP   : {Colors.YELLOW}{src}{Colors.RESET}")
    print(f"    Dst IP   : {Colors.YELLOW}{dst}{Colors.RESET}")
    print(f"    TTL      : {ttl}    Version: {ver}    Hdr: {ihl}B")
    print(f"    Protocol : {proto} ({pname})")

def print_tcp(sp, dp, seq, ack, flags, payload):
    print(f"{Colors.HEADER}  [TCP]{Colors.RESET}")
    print(f"    Src Port : {sp}{svc(sp)}")
    print(f"    Dst Port : {dp}{svc(dp)}")
    print(f"    Seq      : {seq}    Ack: {ack}")
    print(f"    Flags    : {Colors.RED}{' '.join(flags) or 'NONE'}{Colors.RESET}")
    show_payload(payload)

def print_udp(sp, dp, length, payload):
    print(f"{Colors.HEADER}  [UDP]{Colors.RESET}")
    print(f"    Src Port : {sp}{svc(sp)}")
    print(f"    Dst Port : {dp}{svc(dp)}")
    print(f"    Length   : {length} bytes")
    show_payload(payload)

def print_icmp(t, tname, code, csum, payload):
    print(f"{Colors.HEADER}  [ICMP]{Colors.RESET}")
    print(f"    Type     : {t} – {tname}")
    print(f"    Code     : {code}    Checksum: 0x{csum:04x}")
    show_payload(payload)

def print_stats():
    elapsed = time.time() - start_time if start_time else 0
    print(f"\n{Colors.BOLD}{sep('═')}{Colors.RESET}")
    print(f"{Colors.BOLD}  CAPTURE STATISTICS{Colors.RESET}")
    print(sep())
    print(f"  Total Packets : {packet_count}")
    print(f"  TCP           : {stats['tcp']}")
    print(f"  UDP           : {stats['udp']}")
    print(f"  ICMP          : {stats['icmp']}")
    print(f"  Other         : {stats['other']}")
    print(f"  Total Bytes   : {stats['bytes']:,}")
    print(f"  Duration      : {elapsed:.1f}s")
    print(sep('═'))


# ─────────────────────────────────────────────
# Windows raw socket setup
# ─────────────────────────────────────────────
def get_local_ip():
    """Get the machine's primary local IP (needed for Windows bind)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return socket.gethostbyname(socket.gethostname())


def open_socket_windows():
    """Create a promiscuous raw IP socket on Windows."""
    local_ip = get_local_ip()
    print(f"{Colors.CYAN}  Binding to local IP: {local_ip}{Colors.RESET}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sock.bind((local_ip, 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    # Enable promiscuous mode – receives ALL packets on the interface
    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    return sock, local_ip


def open_socket_unix():
    """Create a raw AF_PACKET socket on Linux/macOS."""
    return socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003)), None


# ─────────────────────────────────────────────
# Process one raw packet
# ─────────────────────────────────────────────
def handle_packet(raw_data, is_windows):
    global packet_count
    packet_count += 1
    stats['bytes'] += len(raw_data)
    ts = datetime.now().strftime('%H:%M:%S.%f')[:-3]

    hdr(packet_count, ts)

    # On Linux we get an Ethernet frame; on Windows raw IP starts immediately
    if not is_windows:
        try:
            dst_mac, src_mac, eth_proto, ip_data = parse_ethernet(raw_data)
            print(f"{Colors.BLUE}  [ETHERNET]{Colors.RESET}")
            print(f"    Src MAC  : {src_mac}")
            print(f"    Dst MAC  : {dst_mac}")
            if eth_proto != 8:          # not IPv4
                print(f"  (Non-IPv4 frame EtherType=0x{eth_proto:04x}  skipped)")
                return
        except Exception as e:
            print(f"  [WARN] Ethernet parse error: {e}")
            return
    else:
        ip_data = raw_data

    # ── IPv4 ──
    try:
        ver, ihl, ttl, proto, src, dst, transport = parse_ipv4(ip_data)
        if ver != 4:
            print(f"  (Non-IPv4 packet skipped)")
            return
        print_ip(ver, ihl, ttl, proto, src, dst)
    except Exception as e:
        print(f"  [WARN] IPv4 parse error: {e}")
        return

    # ── Transport ──
    if proto == 6:        # TCP
        stats['tcp'] += 1
        try:
            sp, dp, seq, ack, flags, payload = parse_tcp(transport)
            print_tcp(sp, dp, seq, ack, flags, payload)
        except Exception as e:
            print(f"  [WARN] TCP parse: {e}")

    elif proto == 17:     # UDP
        stats['udp'] += 1
        try:
            sp, dp, length, payload = parse_udp(transport)
            print_udp(sp, dp, length, payload)
        except Exception as e:
            print(f"  [WARN] UDP parse: {e}")

    elif proto == 1:      # ICMP
        stats['icmp'] += 1
        try:
            t, tname, code, csum, payload = parse_icmp(transport)
            print_icmp(t, tname, code, csum, payload)
        except Exception as e:
            print(f"  [WARN] ICMP parse: {e}")

    else:
        stats['other'] += 1
        pname = PROTOCOLS.get(proto, f"Unknown({proto})")
        print(f"  [{pname}]  {len(transport)} bytes")


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
def main():
    global start_time

    print(f"{Colors.BOLD}{Colors.CYAN}")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║           BASIC NETWORK SNIFFER  –  Python / Raw Socket         ║")
    print("║  Captures: Ethernet → IPv4 → TCP / UDP / ICMP + Payload         ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"{Colors.RESET}")

    is_windows = (os.name == 'nt')

    # ── Privilege check ──
    if is_windows:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print(f"{Colors.RED}[ERROR] Please run PowerShell / CMD as Administrator.{Colors.RESET}")
            print("  Right-click PowerShell → Run as administrator → python sniffer.py")
            sys.exit(1)
    else:
        if os.geteuid() != 0:
            print(f"{Colors.RED}[ERROR] Run with:  sudo python3 sniffer.py{Colors.RESET}")
            sys.exit(1)

    # ── Open socket ──
    conn = None
    try:
        if is_windows:
            conn, local_ip = open_socket_windows()
        else:
            conn, _ = open_socket_unix()
    except PermissionError:
        print(f"{Colors.RED}[ERROR] Permission denied – run as Administrator / sudo.{Colors.RESET}")
        sys.exit(1)
    except OSError as e:
        print(f"{Colors.RED}[ERROR] Socket error: {e}{Colors.RESET}")
        sys.exit(1)

    print(f"{Colors.GREEN}[*] Sniffing started. Press Ctrl+C to stop.{Colors.RESET}\n")
    start_time = time.time()

    try:
        while True:
            raw_data, _ = conn.recvfrom(65535)
            handle_packet(raw_data, is_windows)

    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[*] Stopped by user.{Colors.RESET}")
    finally:
        if conn:
            if is_windows:
                try:
                    conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except Exception:
                    pass
            conn.close()
        print_stats()


if __name__ == '__main__':
    main()
