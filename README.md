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
```

## Usage
Put the PCAP in the same folder as `detector.py`, then run:

```bash
python detector.py
```

Right now the file name (`capture.pcap`) and the threshold (`20`) are set at the top of the script. Change those two variables to test another capture or a different threshold.

## Sample output
Tested on `nmap_standard_scan` from the official [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures/) (`NMap Captures.zip`). This is a lab capture of a default Nmap scan.

```text
[+] Loaded 2004 packets successfully.

[+] SYN packets detected: 2000
[+] Starting port scan detection...

[!] ALERT: Possible Port Scan Detected!
    Source IP: 192.168.100.103
    Unique Ports: 1000
---------------------------------------------

[+] Analysis completed.
```

The scanner `192.168.100.103` probed 1,000 unique TCP ports, so it is correctly flagged.

## Project structure
```text
syn-scan-detector/
├── detector.py
├── capture.pcap
└── README.md
```

## Lessons learned
- A SYN scan shows up as many SYN packets without a completed handshake.
- Using a `set` per source IP avoids counting the same port twice.
- A threshold (here, 20 unique ports) helps separate a scan from normal traffic, but the right number depends on the network.
- Always test a detector on both a scan capture and a normal capture, to check for false positives.

## Disclaimer
For educational use only. Analyze only captures you own or that you have permission to use.
