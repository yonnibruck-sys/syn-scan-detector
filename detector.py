from scapy.all import rdpcap, IP, TCP

PCAP_FILE = "capture.pcap"
PORT_SCAN_THRESHOLD = 20

try:
    packets = rdpcap(PCAP_FILE)
    print(f"[+] Loaded {len(packets)} packets successfully.")

except FileNotFoundError:
    print(f"[ERROR] File not found: {PCAP_FILE}")
    raise SystemExit(1)

except Exception as error:
    print(f"[ERROR] Could not read PCAP file: {error}")
    raise SystemExit(1)


scans = {}

syn_packets = 0



for pkt in packets:


    if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
        continue


    flags = int(pkt[TCP].flags)


    syn_flag = flags & 0x02
    ack_flag = flags & 0x10

    if syn_flag and not ack_flag:

        syn_packets += 1


        src_ip = pkt[IP].src
        dst_port = pkt[TCP].dport


        if src_ip not in scans:
            scans[src_ip] = set()


        scans[src_ip].add(dst_port)



print(f"\n[+] SYN packets detected: {syn_packets}")
print("[+] Starting port scan detection...\n")



alerts_found = False

for ip, ports in scans.items():


    if len(ports) >= PORT_SCAN_THRESHOLD:

        alerts_found = True

        print("[!] ALERT: Possible Port Scan Detected!")
        print(f"    Source IP: {ip}")
        print(f"    Unique Ports: {len(ports)}")
        print("-" * 45)



if not alerts_found:
    print("[+] No potential port scans detected.")

print("\n[+] Analysis completed.")
