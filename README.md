# SYN Port Scan Detector

A simple network security tool that analyzes a PCAP file and detects possible TCP SYN port scans.

It looks for source IPs that send SYN packets (SYN set, ACK not set) to many different destination ports. If a source IP reaches 20 or more unique ports, it is flagged as a possible scan.

## Why this matters
A SYN scan (half-open scan) is a common way for an attacker to discover open services without completing the TCP three-way handshake. From a SOC perspective, one host suddenly hitting dozens or hundreds of ports looks very different from normal client traffic.

## How it works
1. Load the PCAP with Scapy (`rdpcap`).
2. Keep only IPv4 TCP packets.
3. Filter packets where the SYN flag is set and the ACK flag is not set.
4. For each source IP, store destination ports in a `set` so each port is counted once.
5. Alert on any source IP whose unique port count is greater than or equal to the threshold (default: 20).

## Requirements
- Python 3
- Scapy

```bash
pip install scapy
