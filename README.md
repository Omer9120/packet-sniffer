# Packet Sniffer

A command-line packet sniffer for Windows, written in Python using only the standard library (raw sockets). Built as a learning project to understand what network traffic looks like at the packet level.

## Features

- Captures IPv4 traffic and parses the IP header (source, destination, protocol, TTL, length)
- Decodes TCP and UDP headers: ports and TCP flags (SYN, ACK, FIN, RST, PSH, URG)
- Labels well-known services (HTTP, HTTPS, DNS, SSH)
- Filters by protocol, port, and TCP flag
- Saves captured packets to CSV
- Prints a summary: packets per protocol, SYN count, top remote addresses

## Usage

Raw sockets require administrator rights: run from an **elevated PowerShell**.

```
python sniffer.py [-P {all,tcp,udp}] [-p PORT] [-f FLAG] [-c COUNT] [-o FILE]
```

| Option | Description |
|---|---|
| `-P`, `--protocol` | `all`, `tcp`, or `udp` (default: all) |
| `-p`, `--port` | show only packets using this port |
| `-f`, `--flag` | show only TCP packets with this flag (SYN, ACK, FIN, RST, PSH, URG) |
| `-c`, `--count` | stop after N matching packets |
| `-o`, `--output` | save matching packets to a CSV file |

### Examples

```
python sniffer.py -P tcp -f syn          # new connection attempts
python sniffer.py -p 53 -P udp           # DNS queries
python sniffer.py -c 200 -o capture.csv  # capture 200 packets and save
```

## What I observed

- The TCP 3-way handshake: SYN, then ACK and data packets (`ACK,PSH`) once a connection is established
- DNS queries going out to two DNS servers in parallel, with larger responses coming back
- UDP traffic on port 443, which is QUIC (HTTPS over UDP)
- Repeated SYN packets from the same source port when a server never answered

## Known limitations

- Windows only (uses `SIO_RCVALL`), IPv4 only
- In my tests, inbound TCP packets did not show up; outbound TCP and both directions of UDP did
- Packet length of some outgoing packets shows as `0` (likely checksum/segmentation offload by the network card)
- Captures only traffic visible to your own machine

## Legal and privacy notice

Only capture traffic on networks you own or have permission to monitor. Capture files can contain personal information: do not share them. `*.pcap`, `*.log`, and `*.csv` files are git-ignored.

## Requirements

Python 3.8+. No external packages.

## Ideas for improvement

- Linux support
- Full two-way TCP capture with Scapy and Npcap
- Count real connections instead of SYN packets
