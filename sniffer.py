
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR
import csv
from collections import Counter
from datetime import datetime

packet_count = 0
protocol_count = Counter()

# Create CSV file
csv_file = open("packets.csv", "w", newline="") 
writer = csv.writer(csv_file)

writer.writerow([
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "DNS Query"
])

def packet_callback(packet):

    global packet_count

    packet_count += 1

    src_ip = "N/A"
    dst_ip = "N/A"
    protocol = "Other"
    src_port = "N/A"
    dst_port = "N/A"
    dns_query = "N/A"

    if IP in packet:

        ip_layer = packet[IP]

        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        if TCP in packet:
            tcp_layer = packet[TCP]

            protocol = "TCP"
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport

        elif UDP in packet:
            udp_layer = packet[UDP]

            src_port = udp_layer.sport
            dst_port = udp_layer.dport

            if DNS in packet:
                protocol = "DNS"

                if DNSQR in packet:
                    dns_query = packet[DNSQR].qname.decode(
                        "utf-8", errors="replace"
                    )

            else:
                protocol = "UDP"

        elif ICMP in packet:
            protocol = "ICMP"

        protocol_count[protocol] += 1

        print("\n========== PACKET DETAILS ==========")
        print("Source IP       :", src_ip)
        print("Destination IP  :", dst_ip)
        print("Protocol        :", protocol)
        print("Source Port     :", src_port)
        print("Destination Port:", dst_port)

        if protocol == "DNS":
            print("DNS Query       :", dns_query)

        print("====================================")

        writer.writerow([
            datetime.now(),
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            dns_query
        ])

        csv_file.flush()

try:
    print("Starting Advanced Network Sniffer...")
    print("Capturing 50 packets. Press Ctrl+C to stop early.")

    sniff(
        prn=packet_callback,
        count=50,
        store=False
    )

except KeyboardInterrupt:
    print("\nCapture stopped by user.")

finally:
    csv_file.close()

    print("\n========== PACKET STATISTICS ==========")
    print("Total packets captured:", packet_count)

    for protocol, count in protocol_count.items():
        print(protocol, ":", count)
#total count may not match as some packets may not have IP layer, so they are not counted in protocol_count
    print("======================================")
    print("Packet information saved to packets.csv")