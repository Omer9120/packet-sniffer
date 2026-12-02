import socket
import struct

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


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
            print(f"{ip['protocol']:5} {ip['src']:>15} -> {ip['dst']:<15} "
                  f"len={ip['total_len']} ttl={ip['ttl']}")
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)


if __name__ == "__main__":
    main()