import argparse
import csv
import socket
import struct
import time
from collections import Counter

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
TCP_FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
             (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]
SERVICES = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS"}


def get_local_ip():
    """Find the IP of the network interface used for internet access."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))  # UDP connect sends no packet
        return s.getsockname()[0]


def parse_ip_header(data):
    """Read the fixed 20-byte IPv4 header."""
    ver_ihl, _, total_len, _, _, ttl, proto, _, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", data[:20]
    )
    return {
        "header_len": (ver_ihl & 0x0F) * 4,
        "total_len": total_len,
        "ttl": ttl,
        "protocol": PROTOCOLS.get(proto, str(proto)),
        "src": socket.inet_ntoa(src),
        "dst": socket.inet_ntoa(dst),
    }


def parse_tcp(data):
    """Read ports and flags from the TCP header."""
    if len(data) < 20:
        return None
    src_port, dst_port, _, _, _, flags, _, _, _ = struct.unpack(
        "!HHLLBBHHH", data[:20]
    )
    names = [name for bit, name in TCP_FLAGS if flags & bit]
    return src_port, dst_port, ",".join(names)


def parse_udp(data):
    """Read ports from the UDP header."""
    if len(data) < 8:
        return None
    src_port, dst_port, _, _ = struct.unpack("!HHHH", data[:8])
    return src_port, dst_port, ""


def matches(args, protocol, sport, dport, flags):
    """Return True if the packet passes all active filters."""
    if args.protocol != "all" and protocol.lower() != args.protocol:
        return False
    if args.port is not None and args.port not in (sport, dport):
        return False
    if args.flag and args.flag not in flags.split(","):
        return False
    return True


def print_summary(shown, protocols, remotes, syn_count):
    print(f"\n--- Summary: {shown} packets ---")
    for proto, n in protocols.most_common():
        print(f"{proto:5} {n}")
    print(f"New TCP connection attempts (SYN): {syn_count}")
    print("Top remote addresses:")
    for addr, n in remotes.most_common(5):
        print(f"  {addr:<16} {n}")


def main():
    parser = argparse.ArgumentParser(
        description="Simple packet sniffer for Windows (run as Administrator). "
        "Only capture traffic on networks you own or have permission to monitor."
    )
    parser.add_argument("-P", "--protocol", choices=["all", "tcp", "udp"],
                        default="all", help="protocol filter (default: all)")
    parser.add_argument("-p", "--port", type=int,
                        help="show only packets using this port, e.g. 443")
    parser.add_argument("-f", "--flag", type=str.upper,
                        choices=["SYN", "ACK", "FIN", "RST", "PSH", "URG"],
                        help="show only TCP packets with this flag")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="stop after N matching packets (0 = unlimited)")
    parser.add_argument("-o", "--output",
                        help="save matching packets to this CSV file")
    args = parser.parse_args()

    out_file = writer = None
    if args.output:
        out_file = open(args.output, "w", newline="", encoding="utf-8")
        writer = csv.writer(out_file)
        writer.writerow(["time", "protocol", "src", "dst", "flags",
                         "service", "length"])

    host = get_local_ip()
    sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sniffer.bind((host, 0))
    sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # promiscuous capture

    print(f"Sniffing on {host}... press Ctrl+C to stop")
    shown = syn_count = 0
    protocols, remotes = Counter(), Counter()
    try:
        while True:
            data, _ = sniffer.recvfrom(65535)
            ip = parse_ip_header(data)
            payload = data[ip["header_len"]:]

            parsed = None
            if ip["protocol"] == "TCP":
                parsed = parse_tcp(payload)
            elif ip["protocol"] == "UDP":
                parsed = parse_udp(payload)

            sport = dport = None
            flags = ""
            if parsed:
                sport, dport, flags = parsed

            if not matches(args, ip["protocol"], sport, dport, flags):
                continue

            src, dst, service = ip["src"], ip["dst"], ""
            if parsed:
                service = SERVICES.get(dport) or SERVICES.get(sport) or ""
                src, dst = f"{src}:{sport}", f"{dst}:{dport}"

            print(f"{ip['protocol']:5} {src:<22} -> {dst:<22} "
                  f"{flags:<12} {service:<6} len={ip['total_len']}")

            if writer:
                writer.writerow([time.strftime("%H:%M:%S"), ip["protocol"],
                                 src, dst, flags, service, ip["total_len"]])

            flag_list = flags.split(",")
            if "SYN" in flag_list and "ACK" not in flag_list:
                syn_count += 1
            remotes[ip["dst"] if ip["src"] == host else ip["src"]] += 1
            protocols[ip["protocol"]] += 1

            shown += 1
            if args.count and shown >= args.count:
                break
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        if out_file:
            out_file.close()
        print_summary(shown, protocols, remotes, syn_count)


if __name__ == "__main__":
    main()