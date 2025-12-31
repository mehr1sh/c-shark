# C-Shark: Terminal Network Packet Sniffer

Terminal-based network packet sniffer built with libpcap that captures, decodes, and analyzes network traffic layer by layer with support for Ethernet, IPv4, IPv6, ARP, TCP, UDP, and application layer protocols.

## Quick Summary

C-Shark is a lightweight packet sniffer that lets you monitor all network traffic on your system. Discover network interfaces, capture packets in real-time, filter by protocol, and inspect packet details with full layer-by-layer analysis including hex dumps. A command-line alternative to Wireshark.

## Core Features

Device Discovery: List all available network interfaces on your system and select which one to monitor

Live Packet Capture: Real-time packet capturing with Ctrl+C to pause (returns to menu) and Ctrl+D to exit cleanly

Layer 2 (Ethernet) Decoding: Display source/destination MAC addresses and identify EtherType (IPv4, IPv6, ARP)

Layer 3 (Network) Decoding: Parse IPv4 headers with TTL, flags, and checksum; IPv6 headers with flow labels and hop limits; ARP requests and replies

Layer 4 (Transport) Decoding: Extract TCP headers with sequence/acknowledgement numbers and flags; UDP headers with port information; identify well-known ports (DNS, HTTP, HTTPS)

Layer 7 (Payload) Inspection: Display first 64 bytes of payload in hex-ASCII format with application protocol identification

Protocol Filtering: Filter captured packets by protocol type (HTTP, HTTPS, DNS, ARP, TCP, UDP)

Session Storage: Store captured packets from last session for later inspection without persistence overhead

In-Depth Packet Analysis: Inspect individual packets with complete hex dumps and human-readable breakdowns of all protocol layers

## Prerequisites

- Linux system with libpcap development libraries installed
- gcc compiler
- make build tool
- Root/sudo privileges for packet sniffing

Installation of dependencies:
```
sudo apt-get install libpcap-dev gcc make
```

## Setup and Build

Clone or download the repository:
```
git clone https://github.com/yourusername/c-shark.git
cd c-shark
```

Build the executable:
```
make
```

The Makefile will compile c-shark.c and link against libpcap

## Running C-Shark

Start the sniffer with root privileges:
```
sudo ./cshark
```

The program will:
1. List all available network interfaces
2. Prompt you to select an interface
3. Display main menu with four options

Main Menu Options:
1. Start Sniffing (All Packets) - Capture all packets on selected interface
2. Start Sniffing (With Filters) - Capture packets matching selected protocol filter
3. Inspect Last Session - Review packets from previous sniffing session
4. Exit C-Shark - Close the application cleanly

During sniffing:
- Press Ctrl+C to stop capturing and return to main menu
- Press Ctrl+D to exit application from any point

## Project Phases and Implementation

Phase 1: Interface Discovery and Basic Capture (5 Points)
- Enumerate all network interfaces using pcap
- Display numbered list for user selection
- Capture packets and display ID, timestamp, length, and first 16 hex bytes

Phase 2: Layer-by-Layer Decoding (15 Points)
- Layer 2 (Ethernet): MAC addresses and EtherType identification
- Layer 3 (IPv4/IPv6/ARP): IP addresses, protocols, TTL, flags, and operation types
- Layer 4 (TCP/UDP): Port numbers with common protocol names, sequence numbers, flags
- Layer 7 (Payload): First 64 bytes in hex-ASCII format with application protocol identification

Phase 3: Protocol Filtering (2 Points)
- Support filtering by HTTP, HTTPS, DNS, ARP, TCP, UDP
- Only display packets matching selected filter during sniffing

Phase 4: Session Storage (2 Points)
- Store captured packets in memory (up to MAX_PACKETS defined in code)
- Manage memory cleanly between sessions
- Display error if user tries to inspect session with no captured packets

Phase 5: In-Depth Inspection (6 Points)
- List summary of all captured packets from last session
- Allow user to select packet ID for detailed analysis
- Display complete packet breakdown with full hex dump
- Show interpretation of all protocol fields alongside raw hex values

## Output Format Examples

Basic Packet Display:
```
Packet #1 | Timestamp: 1757370992.553060 | Length: 66 bytes
L2 (Ethernet): Dst MAC: E6:51:4A:2D:B0:F9 | Src MAC: B4:8C:9D:5D:86:A1
EtherType: IPv4 (0x0800)
```

IPv4 Packet:
```
L3 (IPv4): Src IP: 192.168.1.100 | Dst IP: 8.8.8.8 | Protocol: UDP (17)
TTL: 64 | ID: 0xA664 | Total Length: 52 | Header Length: 20 bytes
```

TCP Packet:
```
L4 (TCP): Src Port: 54321 | Dst Port: 443 (HTTPS) | Seq: 1234567890 | Ack: 9876543210
Flags: [SYN,ACK] | Window: 65535 | Checksum: 0x8F23 | Header Length: 32 bytes
```

Payload Display:
```
L7 (Payload): Identified as DNS on port 53 - 46 bytes
E5 52 01 00 00 01 00 00 00 00 00 00 08 74 61 73 .R...........tas
6B 73 2D 70 61 08 63 6C 69 65 6E 74 73 36 06 67 ks-pa.clients6.g
6F 6F 67 6C 65 03 63 6F 6D 00 00 41 00 01       oogle.com..A..
```

## Code Structure

c-shark.c: Main source file containing:
- Interface discovery and selection
- Packet capture callback handler
- Layer 2-4 protocol parsing and decoding
- Session storage and retrieval
- User interface menu and input handling
- Hex dump formatting for payload display

Makefile: Build configuration
- Compiles c-shark.c
- Links against libpcap library
- Creates executable named cshark

## Important Notes

Root/Sudo Required: Packet sniffing needs network stack access. Always run with sudo

Observe Only: C-Shark is a listener only - never send, inject, or craft packets. Strictly passive monitoring

Loopback Testing: Use localhost (lo interface) for testing if you don't have network access

Memory Management: Session storage is cleaned before each new capture to prevent leaks

Creative Output Design: The format examples are just guidelines. You can design your own interface as long as all required information is clearly displayed

## Supported Protocols and Port Identification

Layer 2: Ethernet only (no VLAN support required)

Layer 3: IPv4, IPv6, ARP

Layer 4: TCP, UDP, ICMP support encouraged

Application Layer Port Identification:
- Port 53: DNS
- Port 80: HTTP
- Port 443: HTTPS
- Port 22: SSH (optional)
- Other ports: Unknown

## Troubleshooting

Permission Denied: Always run with sudo for packet capture

No Interfaces Found: Check if libpcap is installed correctly

Segmentation Fault: Verify packet buffer sizes and memory allocation

Filter Not Working: Ensure protocol filter matches packet detection logic

Empty Session: Confirm packets were captured before trying to inspect session

## Testing and Validation

Test with different network interfaces (WiFi, ethernet, loopback)

Verify output matches expected format for common protocols

Test filter functionality with specific packet types

Try session inspection with various packet counts

Validate hex dumps match actual packet bytes using Wireshark

## References

libpcap Library: http://www.tcpdump.org/papers/sniffing-faq.html

Packet Header Structures: man pages for pcap.h, ethernet.h, ip.h, tcp.h, udp.h

IPv4 and IPv6 Standards: RFC 791, RFC 8200

TCP and UDP Standards: RFC 793, RFC 768

Wireshark Dissector Documentation: https://www.wireshark.org/