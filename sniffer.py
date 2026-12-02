import socket
import struct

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


def main():
    host = get_local_ip()
    sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sniffer.bind((host, 0))
    sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # promiscuous capture

    print(f"Sniffing on {host}... press Ctrl+C to stop")
    try:
        while True:
            data, _ = sniffer.recvfrom(65535)
            ip = parse_ip_header(data)
            payload = data[ip["header_len"]:]

            src, dst = ip["src"], ip["dst"]
            flags, service = "", ""
            parsed = None
            if ip["protocol"] == "TCP":
                parsed = parse_tcp(payload)
            elif ip["protocol"] == "UDP":
                parsed = parse_udp(payload)

            if parsed:
                sport, dport, flags = parsed
                service = SERVICES.get(dport) or SERVICES.get(sport) or ""
                src, dst = f"{src}:{sport}", f"{dst}:{dport}"

            print(f"{ip['protocol']:5} {src:<22} -> {dst:<22} "
                  f"{flags:<12} {service:<6} len={ip['total_len']}")
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)


if __name__ == "__main__":
    main()